import json
import os
import re
import sqlite3
import time
from collections import deque
from email.headerregistry import Address
from hashlib import sha256

from argon2.exceptions import VerifyMismatchError
from starlette.concurrency import run_in_threadpool
from starlette.responses import PlainTextResponse, RedirectResponse
from starlette.templating import Jinja2Templates

import auth
import mailbox_service as mail
import safeguards
import security
import store as s

templates = Jinja2Templates(directory=".")
attempts = {}


def limited(key, cap):
    now = time.monotonic()
    if len(attempts) >= 5000:
        for old in list(attempts):
            if attempts[old][-1] <= now - 60:
                del attempts[old]
        if len(attempts) >= 5000 and key not in attempts:
            return True
    bucket = attempts.setdefault(key, deque())
    while bucket and bucket[0] <= now - 60:
        bucket.popleft()
    if len(bucket) >= cap:
        return True
    bucket.append(now)
    return False


def source(request):
    if os.getenv("TRUST_REAL_IP") == "true" and request.headers.get("x-real-ip"):
        return request.headers["x-real-ip"]
    return request.client.host if request.client else "unknown"


async def throttle(request, call_next):
    path = request.url.path.rstrip("/")
    if path in {"/register", "/authorize", "/token"} and limited(
        (path, source(request)), 20 if path == "/register" else 90
    ):
        return PlainTextResponse(
            "Too many requests", 429, headers={"Retry-After": "60"}
        )
    return await call_next(request)


dummy = s.hasher.hash(s.uid())
hosts = [h.strip().lower() for h in os.environ["MAIL_HOSTS"].split(",") if h.strip()]
headers = {
    "Cache-Control": "no-store, no-transform",
    "Referrer-Policy": "strict-origin",
    "Content-Security-Policy": "default-src 'none'; script-src 'sha256-AKXAz62d6SoDe96O9bhjh5NHFox3NNGH6vg04bUEwgU='; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
}


def user(login):
    with s.db() as c:
        return c.execute("SELECT * FROM users WHERE login=?", (login,)).fetchone()


def verify(config):
    handle = mail.account.set(config)
    try:
        return mail.check()
    finally:
        mail.account.reset(handle)


class ProfileError(ValueError):
    pass


def update(login, form):
    action = form["action"]
    key = form.get("id")
    with s.db() as c:
        if action == "remove":
            c.execute("DELETE FROM accounts WHERE id=? AND owner=?", (key, login))
        elif action == "revoke":
            c.execute("DELETE FROM profiles WHERE id=? AND owner=?", (key, login))
        elif action == "profile":
            name = form.get("name", "").strip()
            ids = form.getlist("account")
            if not name or len(name) > 60:
                raise ProfileError("Zadajte názov profilu s dĺžkou 1 až 60 znakov.")
            if form.get("all"):
                ids = "*"
            elif not ids:
                raise ProfileError("Vyberte aspoň jednu schránku pre MCP profil.")
            elif not set(ids) <= {r["id"] for r in s.accounts(login)}:
                raise ProfileError(
                    "Vybraná schránka nie je dostupná. Vyberte ju znova."
                )
            if form.get("delivery", "off") not in ("off", "draft", "direct"):
                raise ProfileError("Vyberte režim odosielania.")
            c.execute(
                "INSERT INTO profiles VALUES(?,?,?,?,?)",
                (
                    s.uid(),
                    login,
                    name,
                    json.dumps(ids),
                    int("seen" in form)
                    | {"off": 0, "draft": 2, "direct": 4}[
                        form.get("delivery", "draft" if "send" in form else "off")
                    ],
                ),
            )
        elif action in ("add", "refresh"):
            if action == "add":
                config = {
                    k: form[k].strip()
                    for k in ("mail_user", "imap_host", "smtp_host", "sent_folder")
                }
                config.update(port=int(form["port"]), mail_password=form["password"])
                if config["port"] not in (465, 587) or any(
                    config[k] not in hosts for k in ("imap_host", "smtp_host")
                ):
                    raise ValueError()
                if (
                    not Address(addr_spec=config["mail_user"]).domain
                    or not config["mail_password"]
                ):
                    raise ValueError()
            else:
                row = next(r for r in s.accounts(login) if r["id"] == key)
                config = s.decrypt(row["config"])
            safeguards.reserve(login, "connect")
            total, unread = verify(config)
            if action == "add":
                c.execute(
                    "INSERT INTO accounts VALUES(?,?,?,?,?,?,?)",
                    (
                        s.uid(),
                        login,
                        config["mail_user"],
                        s.encrypt(config),
                        total,
                        unread,
                        int(time.time()),
                    ),
                )
            else:
                c.execute(
                    "UPDATE accounts SET total=?, unread=?, checked=? WHERE id=? AND owner=?",
                    (total, unread, int(time.time()), key, login),
                )
        else:
            raise ValueError()


def redirect(url="/"):
    return RedirectResponse(url, status_code=303, headers=headers)


async def panel(request):
    session = request.session
    who = user(session.get("login"))
    if who and who["version"] != session.get("version"):
        session.clear()
        who = None
    if pending := request.query_params.get("request"):
        if not auth.get("pending", pending, auth.Pending):
            return PlainTextResponse("Neplatná žiadosť", 400, headers=headers)
        session["pending"] = pending
        return redirect()
    csrf = session.setdefault("csrf", s.uid())
    profile_form = None
    enrollment = None
    error = None
    registration = os.getenv("ALLOW_REGISTRATION", "false").lower() == "true"
    registering = registration and "register" in request.query_params
    if request.method == "POST":
        form = await request.form()
        if request.headers.get("origin") != s.base or form.get("csrf") != csrf:
            return PlainTextResponse("Forbidden", 403, headers=headers)
        action = form.get("action")
        if action == "logout":
            if who:
                security.log(who["login"], "logout")
            session.clear()
            return redirect()
        if not who:
            login = form.get("login", "").strip().lower()
            key = sha256(login.encode()).digest()
            if (
                limited(("auth", source(request)), 20)
                or limited(("login", key), 8)
                or (action == "register" and limited(("signup", source(request)), 5))
            ):
                return PlainTextResponse("Skúste o minútu.", 429, headers=headers)
            password = form.get("password", "")
            if action == "register":
                if not registration:
                    return PlainTextResponse(
                        "Registrácia je vypnutá.", 403, headers=headers
                    )
                registering = True
                if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", login):
                    error = "Meno musí mať 3 až 64 znakov. Použite písmená bez diakritiky, čísla, bodku, pomlčku alebo podčiarkovník."
                elif not 14 <= len(password) <= 256:
                    error = "Heslo musí mať 14 až 256 znakov."
                elif password != form.get("confirm"):
                    error = "Heslá sa nezhodujú."
                else:
                    hashed = await run_in_threadpool(s.hasher.hash, password)
                    version = s.uid()
                    try:
                        with s.db() as c:
                            c.execute(
                                "INSERT INTO users(login,hash,version) VALUES(?,?,?)",
                                (login, hashed, version),
                            )
                    except sqlite3.IntegrityError:
                        error = "Toto používateľské meno je obsadené."
                    else:
                        security.log(login, "register")
                        session.update(login=login, version=version, csrf=s.uid())
                        return redirect()
            else:
                row = user(form.get("login", "").strip().lower())
                try:
                    valid = await run_in_threadpool(
                        s.hasher.verify,
                        row["hash"] if row else dummy,
                        form.get("password", ""),
                    )
                except VerifyMismatchError:
                    valid = False
                if row and valid and security.verify(row, form.get("otp", "").strip()):
                    security.log(login, "login")
                    session.update(
                        login=row["login"], version=row["version"], csrf=s.uid()
                    )
                    return redirect()
                if row:
                    security.log(login, "login", "error")
                error = "Nesprávne meno, heslo alebo overovací kód."
        elif action in ("setup", "enable", "disable"):
            login = who["login"]
            if limited(("factor", login), 8):
                return PlainTextResponse("Skúste o minútu.", 429, headers=headers)
            try:
                valid = await run_in_threadpool(
                    s.hasher.verify, who["hash"], form.get("password", "")
                )
            except VerifyMismatchError:
                valid = False
            if valid and action == "setup" and not security.enabled(login):
                enrollment = security.setup(who, csrf)
            else:
                version = (
                    valid
                    and action != "setup"
                    and security.verify(
                        who,
                        form.get("otp", "").strip(),
                        action,
                        csrf,
                        form.get("challenge", ""),
                    )
                )
                security.log(login, "mfa_" + action, "ok" if version else "error")
                if version:
                    session.update(
                        version=version,
                        csrf=s.uid(),
                        notice="Dvojfaktorové overenie je zapnuté."
                        if action == "enable"
                        else "Dvojfaktorové overenie je vypnuté.",
                    )
                    return redirect()
                error = "Overenie zlyhalo. Skontrolujte heslo a použite nový kód. Pri aktivácii začnite znova."
        elif action in ("send_once", "discard"):
            session["notice"] = await run_in_threadpool(
                safeguards.decide, who["login"], form.get("id"), action == "send_once"
            )
            return redirect()
        elif action == "cancel":
            session.pop("pending", None)
            return redirect()
        elif action == "approve":
            try:
                if session.get("pending") != form["request"]:
                    raise ValueError()
                url = auth.consent(session.pop("pending"), form["id"], who["login"])
                security.log(who["login"], "oauth_approve")
                return redirect(url)
            except (ValueError, KeyError):
                error = "Žiadosť vypršala. Pripojte sa znova cez ChatGPT."
        else:
            try:
                if action not in ("profile", "add", "refresh", "remove", "revoke"):
                    return PlainTextResponse("Invalid action", 400, headers=headers)
                if action == "profile":
                    profile_form = form
                with security.record(who["login"], action):
                    await run_in_threadpool(update, who["login"], form)
                return redirect()
            except ProfileError as exc:
                error = str(exc)
            except sqlite3.IntegrityError:
                error = "Táto adresa alebo názov už existuje."
            except Exception:
                error = (
                    "MCP profil sa nepodarilo uložiť."
                    if action == "profile"
                    else "Skontrolujte údaje, priečinok odoslanej pošty a dostupnosť IMAP aj SMTP."
                )
    rows, profiles = [], []
    if who:
        rows = s.accounts(who["login"])
        with s.db() as c:
            for p in c.execute("SELECT * FROM profiles WHERE owner=?", (who["login"],)):
                scope = (
                    "Všetky aj budúce schránky"
                    if json.loads(p["selection"]) == "*"
                    else ", ".join(r["address"] for r in s.allowed(p))
                )
                profiles.append(
                    dict(
                        p,
                        scope=scope,
                        rights=[
                            "iba čítanie",
                            "čítanie a označovanie",
                            "čítanie a návrhy e-mailov",
                            "čítanie, označovanie a návrhy e-mailov",
                            "čítanie a priame odosielanie bez potvrdenia v Mailbridge",
                            "čítanie, označovanie a priame odosielanie bez potvrdenia v Mailbridge",
                        ][p["writable"]],
                    )
                )
    pending_key = session.get("pending")
    grant = auth.get("pending", pending_key, auth.Pending) if pending_key else None
    if pending_key and not grant:
        session.pop("pending", None)
        error = "Žiadosť vypršala. Spustite pripojenie znova."
    return templates.TemplateResponse(
        request,
        "index.html",
        dict(
            csrf=csrf,
            who=who,
            enrollment=enrollment,
            profile_form=profile_form,
            mfa=security.enabled(who["login"]) if who else False,
            history=security.history(who["login"]) if who else [],
            drafts=safeguards.pending(who["login"]) if who else [],
            notice=session.pop("notice", None),
            registration=registration,
            registering=registering,
            error=error,
            rows=rows,
            profiles=profiles,
            pending=session.get("pending"),
            provider="Claude"
            if grant and str(grant.redirect_uri) == auth.CLAUDE_CALLBACK
            else "ChatGPT",
            hosts=hosts,
            endpoint=s.base + "/mcp",
        ),
        headers=headers,
    )
