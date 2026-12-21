"""Server-enforced limits shared by all profiles of a user."""

import time
from email.headerregistry import Address

from fastmcp.exceptions import ToolError

import mailbox_service as mail
import attachments
import security
import store

SEND = {"send_mail": mail.send_mail, "reply_mail": mail.reply_mail}
LIMITS = {"send": (5, 50), "seen": (10, 100), "connect": (5, 60), "read": (60, 2000)}


def reserve(owner, kind):
    minute, day = LIMITS[kind]
    now = int(time.time())
    with store.db() as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute("DELETE FROM usage WHERE stamp<=?", (now - 86400,))
        recent, total = c.execute(
            "SELECT count(*) FILTER(WHERE stamp>?), count(*) FROM usage WHERE owner=? AND kind=?",
            (now - 60, owner, kind),
        ).fetchone()
        if recent >= minute or total >= day:
            raise ToolError("Rate limit reached. Do not retry automatically.")
        c.execute("INSERT INTO usage VALUES(?,?,?)", (owner, kind, now))


def submit(p, row, name, args):
    if name not in SEND or (p["writable"] & 6) not in (2, 4):
        raise ToolError("Sending disabled")
    to = args["to"]
    address = Address(addr_spec=to)
    if (
        not address.domain
        or not address.username
        or address.addr_spec != to
        or len(to) > 254
        or not args["body"].strip()
        or len(args["body"]) > 50000
        or len(args.get("subject", "")) > 500
        or any(x in args.get("subject", "") for x in "\r\n")
    ):
        raise ToolError("Invalid recipient, subject or body")
    reserve(p["owner"], "send")
    if args.get("attachments"):
        token = mail.account.set(store.decrypt(row["config"]))
        try:

            def fetch(folder, key):
                reserve(p["owner"], "read")
                return mail.fetch(folder, key)

            args["attachments"] = attachments.prepare(args["attachments"], fetch)
        finally:
            mail.account.reset(token)
    if p["writable"] & 4:
        token = mail.account.set(store.decrypt(row["config"]))
        try:
            result = SEND[name](**args)
        finally:
            mail.account.reset(token)
        if result["status"] == "accepted":
            security.log(p["owner"], "smtp_accepted")
        else:
            security.log(p["owner"], "smtp_uncertain", "error")
        return result
    now = int(time.time())
    with store.db() as c:
        c.execute("DELETE FROM drafts WHERE expires<=?", (now,))
        c.execute(
            "INSERT INTO drafts VALUES(?,?,?,?,?,?,?)",
            (
                store.uid(),
                p["owner"],
                p["id"],
                row["id"],
                name,
                store.encrypt(args),
                now + 600,
            ),
        )
    return {
        "status": "pending, NOT sent. Ask the user to confirm in Mailbridge within 10 minutes. Do not retry.",
        "url": store.base + "/",
    }


def pending(login):
    with store.db() as c:
        c.execute("DELETE FROM drafts WHERE expires<=?", (int(time.time()),))
        rows = c.execute(
            """SELECT d.*, a.address FROM drafts d
            JOIN accounts a ON a.id=d.account AND a.owner=d.owner
            JOIN profiles p ON p.id=d.profile AND p.owner=d.owner AND (p.writable & 2)=2
            WHERE d.owner=? ORDER BY d.expires""",
            (login,),
        ).fetchall()
    return [dict(r, args=store.decrypt(r["payload"])) for r in rows]


def decide(login, key, approve):
    with store.db() as c:
        draft = c.execute(
            "DELETE FROM drafts WHERE owner=? AND id=? AND expires>? RETURNING *",
            (login, key, int(time.time())),
        ).fetchone()
    if draft and not approve:
        security.log(login, "discard")
    if not draft or not approve:
        return "Koncept bol odstránený alebo už nie je dostupný."
    p = store.profile(draft["profile"], login)
    if not p or not (p["writable"] & 2):
        return "Prístup bol zrušený."
    row = next((a for a in store.allowed(p) if a["id"] == draft["account"]), None)
    if not row:
        return "Schránka bola odpojená."
    token = mail.account.set(store.decrypt(row["config"]))
    try:
        security.log(login, "send_approved")
        result = SEND[draft["name"]](**store.decrypt(draft["payload"]))
        if result["status"] == "accepted":
            security.log(login, "smtp_accepted")
            return "SMTP server prijal správu." + (
                " Kópia nebola uložená." if not result["sent_copy"] else ""
            )
    except Exception:
        pass
    finally:
        mail.account.reset(token)
    security.log(login, "smtp_uncertain", "error")
    return "Odoslanie sa nepodarilo potvrdiť. Pred opakovaním skontrolujte poštu."
