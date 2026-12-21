import json
import os
import secrets
import sqlite3
from contextlib import contextmanager

from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv(interpolate=False)
if (
    len(os.environ.get("SESSION_KEY", "")) < 32
    or os.environ["SESSION_KEY"] == os.environ["DATA_KEY"]
):
    raise ValueError("Provide separate random SESSION_KEY and DATA_KEY")
cipher = Fernet(os.environ["DATA_KEY"])
base = os.environ["PUBLIC_URL"].rstrip("/")
if not base.startswith("https://"):
    raise ValueError("HTTPS required")
hasher = PasswordHasher()


@contextmanager
def db():
    conn = sqlite3.connect(os.getenv("DATABASE", "mail.sqlite"), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(login TEXT PRIMARY KEY, hash TEXT, version TEXT);
        CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY, owner TEXT, address TEXT, config BLOB,
          total INTEGER, unread INTEGER, checked INTEGER, UNIQUE(owner,address));
        CREATE TABLE IF NOT EXISTS profiles(id TEXT PRIMARY KEY, owner TEXT, name TEXT, selection TEXT,
          writable INTEGER, UNIQUE(owner,name));
        CREATE TABLE IF NOT EXISTS factors(owner TEXT PRIMARY KEY, secret BLOB, last_step INTEGER);
        CREATE TABLE IF NOT EXISTS activity(owner TEXT,event TEXT,result TEXT,stamp INTEGER);
        CREATE INDEX IF NOT EXISTS activity_time ON activity(stamp);
        CREATE INDEX IF NOT EXISTS activity_user ON activity(owner);
        CREATE TABLE IF NOT EXISTS usage(owner TEXT, kind TEXT, stamp INTEGER);
        CREATE INDEX IF NOT EXISTS by_stamp ON usage(stamp);
        CREATE INDEX IF NOT EXISTS by_owner ON usage(owner,kind,stamp);
        CREATE TABLE IF NOT EXISTS drafts(id TEXT PRIMARY KEY, owner TEXT, profile TEXT, account TEXT,
           name TEXT, payload BLOB, expires INTEGER);
        CREATE TRIGGER IF NOT EXISTS clear_profile AFTER DELETE ON profiles BEGIN
           DELETE FROM drafts WHERE profile=old.id;
        END;
        CREATE TRIGGER IF NOT EXISTS clear_account AFTER DELETE ON accounts BEGIN
           DELETE FROM drafts WHERE account=old.id;
        END;
        CREATE TABLE IF NOT EXISTS rotations(digest TEXT PRIMARY KEY, family TEXT, client TEXT, used INTEGER, expires INTEGER);
        CREATE INDEX IF NOT EXISTS rotation_family ON rotations(family);
        CREATE TABLE IF NOT EXISTS oauth(id TEXT PRIMARY KEY, kind TEXT, data BLOB, expires INTEGER);
        """)


def uid():
    return secrets.token_urlsafe(32)


def encrypt(data):
    return cipher.encrypt(json.dumps(data).encode())


def decrypt(data):
    return json.loads(cipher.decrypt(data))


def accounts(owner):
    with db() as c:
        return c.execute(
            "SELECT * FROM accounts WHERE owner=? ORDER BY address", (owner,)
        ).fetchall()


def profile(pid, owner=None):
    with db() as c:
        row = c.execute("SELECT * FROM profiles WHERE id=?", (pid,)).fetchone()
        if row and (owner is None or row["owner"] == owner):
            return row


def allowed(p):
    selection = json.loads(p["selection"])
    return [r for r in accounts(p["owner"]) if selection == "*" or r["id"] in selection]


if __name__ == "__main__":
    import sys
    from getpass import getpass

    init()
    login = sys.argv[1].strip().lower()
    password = getpass("Nové heslo: ")
    if not login or len(password) < 14 or password != getpass("Zopakujte heslo: "):
        sys.exit("Skontrolujte meno a heslo (min. 14 znakov).")
    with db() as c:
        c.execute(
            "INSERT OR REPLACE INTO users VALUES(?,?,?)",
            (login, hasher.hash(password), uid()),
        )
        c.execute("DELETE FROM profiles WHERE owner=?", (login,))
        if "--reset-mfa" in sys.argv[2:]:
            c.execute("DELETE FROM factors WHERE owner=?", (login,))
        c.execute(
            "INSERT INTO activity VALUES(?,?,?,strftime('%s','now'))",
            (
                login,
                "admin_reset_mfa"
                if "--reset-mfa" in sys.argv[2:]
                else "admin_password",
                "ok",
            ),
        )
