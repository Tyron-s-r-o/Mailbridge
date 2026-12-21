"""Local TOTP enrollment and per-user activity history."""

import json
import re
import time
from contextlib import contextmanager

import pyotp
import segno
from cryptography.fernet import InvalidToken

import store as s


def enabled(login):
    with s.db() as c:
        return bool(
            c.execute("SELECT 1 FROM factors WHERE owner=?", (login,)).fetchone()
        )


def setup(who, csrf):
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=who["login"], issuer_name="Mailbridge"
    )
    return dict(
        secret=secret,
        qr=segno.make_qr(uri).png_data_uri(scale=5),
        challenge=s.encrypt([who["login"], who["version"], csrf, secret]).decode(),
    )


def step(secret, code):
    if not re.fullmatch("[0-9]{6}", code):
        return None
    now = int(time.time())
    otp = pyotp.TOTP(secret)
    for shift in (0, -1, 1):
        instant = now + shift * 30
        if otp.verify(code, for_time=instant):
            return instant // 30
    return None


def verify(who, code, change=None, csrf="", challenge=""):
    login = who["login"]
    with s.db() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM factors WHERE owner=?", (login,)).fetchone()
        if change == "enable":
            if row:
                return False
            try:
                owner, version, nonce, secret = json.loads(
                    s.cipher.decrypt(challenge.encode(), ttl=600)
                )
            except (InvalidToken, ValueError, TypeError):
                return False
            if (owner, version, nonce) != (login, who["version"], csrf):
                return False
            stamp = step(secret, code)
            if stamp is None:
                return False
            c.execute(
                "INSERT INTO factors VALUES(?,?,?)", (login, s.encrypt(secret), stamp)
            )
        elif row:
            stamp = step(s.decrypt(row["secret"]), code)
            if stamp is None or stamp <= row["last_step"]:
                return False
            if change == "disable":
                c.execute("DELETE FROM factors WHERE owner=?", (login,))
            else:
                c.execute(
                    "UPDATE factors SET last_step=? WHERE owner=?", (stamp, login)
                )
        elif change:
            return False
        if change:
            version = s.uid()
            if not c.execute(
                "UPDATE users SET version=? WHERE login=? AND version=?",
                (version, login, who["version"]),
            ).rowcount:
                c.rollback()
                return False
            return version
        return True


def log(owner, event, result="ok"):
    with s.db() as c:
        now = int(time.time())
        c.execute("DELETE FROM activity WHERE stamp<?", (now - 30 * 86400,))
        c.execute("INSERT INTO activity VALUES(?,?,?,?)", (owner, event, result, now))


@contextmanager
def record(owner, event):
    try:
        yield
    except Exception:
        log(owner, event, "error")
        raise
    else:
        log(owner, event)


def history(owner):
    with s.db() as c:
        return c.execute(
            """SELECT datetime(stamp,'unixepoch') as moment,event,result FROM activity
            WHERE owner=? AND stamp>=? ORDER BY rowid DESC LIMIT 50""",
            (owner, int(time.time()) - 30 * 86400),
        ).fetchall()
