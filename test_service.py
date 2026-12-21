import base64
import hashlib
import os
import re
import tempfile
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.fernet import Fernet
from starlette.testclient import TestClient

tmp = tempfile.TemporaryDirectory()
os.environ.update(
    DATABASE=tmp.name + "/db",
    DATA_KEY=Fernet.generate_key().decode(),
    PUBLIC_URL="https://mail.example.org",
    SESSION_KEY=Fernet.generate_key().decode(),
    MAIL_HOSTS="imap.example.org,smtp.example.org",
)
import mailbox_service as mail
import server
import store


@pytest.mark.parametrize("replay", [False, True])
@pytest.mark.parametrize("provider", ["Claude", "ChatGPT", "lokálnu aplikáciu (Codex)"])
def test_flow(monkeypatch, replay, tmp_path, provider):
    import panel

    panel.attempts.clear()
    monkeypatch.setenv("DATABASE", str(tmp_path / "flow.sqlite"))
    store.init()
    with TestClient(server.app, base_url=store.base) as c:

        def post(action, **data):
            page = c.get("/")
            csrf = re.search('name=csrf value="([^"]+)', page.text)[1]
            return c.post(
                "/",
                data=dict(csrf=csrf, action=action, **data),
                headers={"origin": store.base},
                follow_redirects=action != "approve",
            )

        with store.db() as db:
            db.execute(
                "INSERT INTO users VALUES(?,?,?)",
                ("alice", store.hasher.hash("pass"), "version"),
            )
            db.execute(
                "INSERT INTO accounts VALUES('bob','bob','private',?,1,1,1)",
                (store.encrypt({}),),
            )
        assert "Moje schránky" in post("login", login="alice", password="pass").text
        monkeypatch.setattr(mail, "check", lambda: (18, 4))
        for name in ("first", "second"):
            resp = post(
                "add",
                mail_user=name + "@example.org",
                password="secret",
                imap_host="imap.example.org",
                smtp_host="smtp.example.org",
                port="465",
                sent_folder="",
            )
            if name == "first":
                assert re.search(r'name=account value="[^"]+" checked', resp.text)
            assert "18 správ" in resp.text and "private" not in resp.text
        missing = post("profile", name="Tyron Test", delivery="direct")
        assert "Vyberte aspoň jednu schránku" in missing.text
        assert (
            'value="Tyron Test"' in missing.text
            and "value=direct checked" in missing.text
        )
        assert (
            "Vybraná schránka nie je dostupná"
            in post("profile", name="Invalid", account="bob").text
        )
        post("profile", name="Reader", account=store.accounts("alice")[0]["id"])
        with store.db() as db:
            profiles = db.execute("SELECT id FROM profiles").fetchall()
            assert len(profiles) == 1
            pid = profiles[0][0]
        assert c.post("/mcp").status_code == 401
        html = c.get("/").text
        assert (
            "https://chatgpt.com/plugins" in html
            and "https://claude.ai/customize/connectors" in html
        )
        uri = (
            "https://claude.ai/api/mcp/auth_callback"
            if provider == "Claude"
            else "https://chatgpt.com/connector_platform_oauth_redirect"
        )
        if "Codex" in provider:
            uri = "http://127.0.0.1:53217/callback/XuuuHAzzHOni"
        reg = c.post(
            "/register",
            json=dict(
                redirect_uris=[uri],
                token_endpoint_auth_method="none",
                grant_types=["authorization_code", "refresh_token"],
            ),
        )
        assert reg.status_code == 201, reg.text
        client = reg.json()["client_id"]
        verifier = store.uid()
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        page = c.get(
            "/authorize",
            params=dict(
                client_id=client,
                redirect_uri=uri,
                response_type="code",
                code_challenge=challenge,
                code_challenge_method="S256",
                resource=store.base + "/mcp",
                state="abc",
            ),
        )
        assert f"Povoliť prístup pre {provider}?" in page.text, page.text[:300]
        pending = re.search('name=request value="([^"]+)', page.text)[1]
        redirect = post("approve", id=pid, request=pending)
        callback = parse_qs(urlparse(redirect.headers["location"]).query)
        assert callback["iss"] == [
            c.get("/.well-known/oauth-authorization-server").json()["issuer"]
        ]
        code = callback["code"][0]
        grant = dict(
            client_id=client,
            code=code,
            code_verifier=verifier,
            redirect_uri=uri,
            grant_type="authorization_code",
        )
        token = c.post("/token", data=grant)
        assert token.status_code == 200, token.text
        assert c.post("/token", data=grant).status_code in (400, 401)
        old_refresh = token.json()["refresh_token"]
        token = c.post(
            "/token",
            data=dict(
                client_id=client,
                grant_type="refresh_token",
                refresh_token=token.json()["refresh_token"],
            ),
        )
        assert token.status_code == 200, token.text

        def call(name, **args):
            return c.post(
                "/mcp",
                headers={
                    "Authorization": "Bearer " + token.json()["access_token"],
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": args},
                },
            )

        result = call("list_accounts")
        assert "first@example.org" in result.text and "second" not in result.text, (
            result.text
        )
        monkeypatch.setattr(mail, "connection", lambda: None)
        assert (
            "Read-only"
            in call("mark_read", account="first@example.org", message_key="1:2").text
        )
        assert "unavailable" in call("folders", account="second@example.org").text
        from unittest.mock import Mock

        import safeguards

        send = Mock(return_value={"status": "accepted", "sent_copy": True})
        monkeypatch.setitem(safeguards.SEND, "send_mail", send)
        args = dict(
            account="first@example.org",
            to="client@example.org",
            body="Review me",
            subject="Test",
        )
        with store.db() as db:
            db.execute("UPDATE profiles SET writable=1 WHERE id=?", (pid,))
        assert "Read-only" in call("send_mail", **args).text
        with store.db() as db:
            db.execute("UPDATE profiles SET writable=2 WHERE id=?", (pid,))
        msg = invoice_message()
        monkeypatch.setattr(mail, "fetch", lambda *a, **kw: (msg, ()))
        src = dict(message_key="7:1", attachment_index=1)
        result = call("read_attachment", account=args["account"], **src)
        assert "EUR 42.50" in result.text, result.text
        response = call("send_mail", attachments=[src], **args)
        assert "NOT sent" in response.text, response.text
        send.assert_not_called()
        assert "invoice.pdf" in c.get("/").text
        assert "Review me" in c.get("/").text
        draft = safeguards.pending("alice")[0]["id"]
        safeguards.decide("bob", draft, True)
        send.assert_not_called()
        post("send_once", id=draft)
        post("send_once", id=draft)
        send.assert_called_once()
        post(
            "profile",
            name="Direct",
            delivery="direct",
            account=store.accounts("alice")[0]["id"],
        )
        with store.db() as db:
            rights = db.execute(
                "SELECT writable FROM profiles WHERE owner='alice' AND name='Direct'"
            ).fetchone()[0]
            assert rights == 4
            db.execute("UPDATE profiles SET writable=? WHERE id=?", (rights, pid))
        assert send.call_args.kwargs["attachments"][0]["filename"] == "invoice.pdf"
        upload = dict(filename="suma.csv", content_base64="NDI=")
        assert "accepted" in call("send_mail", attachments=[upload], **args).text
        assert send.call_args.kwargs["attachments"][0]["size"] == 2
        assert send.call_count == 2
        reply = Mock(return_value={"status": "accepted", "sent_copy": True})
        monkeypatch.setitem(safeguards.SEND, "reply_mail", reply)
        assert (
            "accepted"
            in call(
                "reply_mail",
                account=args["account"],
                to=args["to"],
                body="Hello",
                message_key="7:1",
            ).text
        )
        reply.assert_called_once()
        assert not safeguards.pending("alice")
        assert (
            "Read-only"
            in call("mark_read", account=args["account"], message_key="7:1").text
        )
        assert (
            "unavailable"
            in call("send_mail", **dict(args, account="second@example.org")).text
        )
        for _ in range(2):
            assert "accepted" in call("send_mail", **args).text
        assert "Rate limit" in call("send_mail", **args).text
        assert send.call_count == 4
        if replay:
            assert c.post(
                "/token",
                data=dict(
                    client_id=client,
                    grant_type="refresh_token",
                    refresh_token=old_refresh,
                ),
            ).status_code in (400, 401)
            assert store.profile(pid)
        else:
            post("revoke", id=pid)
        assert call("list_accounts").status_code == 401


def test_mail(monkeypatch):
    from contextlib import nullcontext
    from unittest.mock import MagicMock

    import pytest

    imap = MagicMock()
    imap.select_folder.return_value = {b"UIDVALIDITY": 7}
    imap.search.return_value = [1]
    raw = b"From: sender@example.org\r\nSubject: Hello\r\nMessage-ID: <a@example.org>\r\n\r\nTest"
    imap.fetch.return_value = {
        1: {
            b"FLAGS": (),
            b"BODY[]": raw,
            b"BODY[HEADER]": raw,
            b"RFC822.SIZE": len(raw),
        }
    }
    monkeypatch.setattr(mail, "connection", lambda: nullcontext(imap))
    assert mail.search_mail()["messages"][0]["message_key"] == "7:1"
    assert mail.read_mail("7:1")["body"] == "Test"
    imap.fetch.assert_called_with([1], ["BODY.PEEK[]", "FLAGS"])
    with pytest.raises(ValueError):
        mail.mark_read("8:1")
    imap.add_flags.return_value = {1: (mail.SEEN,)}
    assert mail.mark_read("7:1")
    smtp = MagicMock()
    monkeypatch.setattr(mail, "smtp_connection", lambda: smtp)
    token = mail.account.set({"mail_user": "me@example.org", "sent_folder": "Sent"})
    try:
        with pytest.raises(ValueError):
            mail.reply_mail("7:1", "wrong@example.org", "Test")
        smtp.sendmail.assert_not_called()
        imap.append.side_effect = OSError()
        result = mail.reply_mail("7:1", "sender@example.org", "Test")
        assert result["status"] == "accepted" and not result["sent_copy"]
        smtp.sendmail.assert_called_once()
        assert b"In-Reply-To: <a@example.org>" in smtp.sendmail.call_args.args[2]
        mail.send_mail("other@example.org", "Hello", "Hey")
        assert smtp.sendmail.call_count == 2
    finally:
        mail.account.reset(token)


def test_signup(monkeypatch):
    monkeypatch.setenv("ALLOW_REGISTRATION", "true")
    with store.db() as db:
        db.execute(
            "INSERT INTO accounts VALUES('other','other','hidden@example.org',?,1,1,1)",
            (store.encrypt({}),),
        )
    with TestClient(server.app, base_url=store.base) as c:

        def submit(action, **data):
            csrf = re.search('name=csrf value="([^"]+)', c.get("/").text)[1]
            return c.post(
                "/",
                data=dict(csrf=csrf, action=action, **data),
                headers={"origin": store.base},
            )

        assert "Zopakujte heslo" in c.get("/?register").text
        args = dict(login="NewUser", password="correct horse battery")
        assert "nezhodujú" in submit("register", **args, confirm="different").text
        page = submit("register", **args, confirm=args["password"])
        assert "Moje schránky" in page.text and "hidden@example.org" not in page.text
        submit("logout")
        assert (
            "obsadené"
            in submit(
                "register",
                login="newuser",
                password="another password",
                confirm="another password",
            ).text
        )
        monkeypatch.setenv("ALLOW_REGISTRATION", "false")
        assert "Zaregistrovať" not in c.get("/").text
        assert submit("register", **args).status_code == 403
        assert "Moje schránky" in submit("login", **args).text


def test_parallel_limits():
    from concurrent.futures import ThreadPoolExecutor

    from fastmcp.exceptions import ToolError

    import safeguards

    def mark(i):
        try:
            safeguards.reserve("parallel", "seen")
            return True
        except ToolError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(mark, range(25))) == 10
    safeguards.reserve("another", "seen")


def test_mfa_history(monkeypatch, tmp_path):
    import pyotp

    import panel
    import security

    monkeypatch.setenv("DATABASE", str(tmp_path / "mfa.sqlite"))
    store.init()
    password = "long private password"
    with store.db() as db:
        db.execute(
            "INSERT INTO users VALUES(?,?,?)",
            ("tester", store.hasher.hash(password), "v1"),
        )
    security.log("other", "private_event")
    with TestClient(server.app, base_url=store.base) as c:

        def post(action, **data):
            csrf = re.search('name=csrf value="([^"]+)', c.get("/").text)[1]
            return c.post(
                "/",
                data=dict(csrf=csrf, action=action, password=password, **data),
                headers={"origin": store.base},
            )

        assert "Moje schránky" in post("login", login="tester").text
        setup = post("setup")
        assert "data:image/png;base64" in setup.text
        secret = re.search("<code>([A-Z2-7]{32})</code>", setup.text)[1]
        challenge = re.search('name=challenge value="([^"]+)', setup.text)[1]
        totp = pyotp.TOTP(secret)
        code = totp.now()
        assert "je zapnuté" in post("enable", otp=code, challenge=challenge).text
        post("logout")
        assert "Moje schránky" not in post("login", login="tester").text
        assert "Moje schránky" not in post("login", login="tester", otp=code).text
        fresh = totp.at(security.time.time() + 30)
        page = post("login", login="tester", otp=fresh)
        assert "Moje schránky" in page.text and "private_event" not in page.text
        assert "Aktivácia MFA" in page.text and secret not in page.text
        assert not security.verify(panel.user("tester"), fresh)
        assert password not in str([dict(r) for r in security.history("tester")])


def test_form_origin_policy():
    with TestClient(server.app, base_url=store.base) as client:
        page = client.get("/")
        assert page.headers["referrer-policy"] == "strict-origin"
        csrf = re.search('name=csrf value="([^"]+)', page.text)[1]
        for origin, value in [
            ("null", csrf),
            ("https://other.example", csrf),
            (store.base, "invalid"),
        ]:
            assert (
                client.post(
                    "/",
                    headers={"origin": origin},
                    data={"action": "login", "csrf": value},
                ).status_code
                == 403
            )


def test_loopback_redirects():
    from auth import provider_for

    for url in ("http://127.0.0.1/callback", "http://127.0.0.1:45678/callback"):
        assert "Codex" in provider_for(url)
    for url in (
        "http://127.0.0.1.example.org/callback",
        "http://127.0.0.1:4500/other",
        "http://127.0.0.1:4500/callback?next=abc",
    ):
        assert provider_for(url) is None


def invoice_message():
    from email.message import EmailMessage
    from io import BytesIO
    from pypdf import PdfWriter
    from pypdf.generic import DictionaryObject, NameObject, DecodedStreamObject

    pdf = PdfWriter()
    page = pdf.add_blank_page(400, 500)
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})}
    )
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 14 Tf 40 400 Td (Invoice 123 - EUR 42.50) Tj ET")
    page[NameObject("/Contents")] = stream
    out = BytesIO()
    pdf.write(out)
    msg = EmailMessage()
    msg["From"] = "sender@example.org"
    msg.set_content("Invoice attached")
    msg.add_attachment(
        out.getvalue(), maintype="application", subtype="pdf", filename="invoice.pdf"
    )
    return msg


def test_attachment_delivery(monkeypatch):
    from unittest.mock import MagicMock
    import attachments
    from fastmcp.exceptions import ToolError

    msg = invoice_message()
    monkeypatch.setattr(mail, "fetch", lambda *a, **k: (msg, ()))
    smtp = MagicMock()
    monkeypatch.setattr(mail, "smtp_connection", lambda: smtp)
    files = attachments.prepare(
        [
            attachments.Reference(message_key="1:2", attachment_index=1),
            attachments.File(filename="suma.csv", content_base64="NDI="),
        ],
        mail.fetch,
    )
    token = mail.account.set({"mail_user": "me@example.org"})
    try:
        mail.send_mail("client@example.org", "Test", "See attached", files)
        mail.reply_mail("1:2", "sender@example.org", "See attached", attachments=files)
        for sent in smtp.sendmail.call_args_list:
            parsed = mail.message_from_bytes(sent.args[2], policy=mail.policy.default)
            first, second = parsed.iter_attachments()
            assert first.get_payload(decode=True) == next(
                msg.iter_attachments()
            ).get_payload(decode=True)
            assert second.get_payload(decode=True) == b"42"
        with pytest.raises(ToolError):
            mail.read_attachment("1:2", 0)
        with pytest.raises(ToolError):
            attachments.prepare(
                [attachments.File(filename="../file", content_base64="NDI=")],
                mail.fetch,
            )
        monkeypatch.setattr(attachments, "MAX_BYTES", 1)
        with pytest.raises(ToolError):
            attachments.prepare(
                [attachments.File(filename="file", content_base64="NDI=")], mail.fetch
            )
    finally:
        mail.account.reset(token)
