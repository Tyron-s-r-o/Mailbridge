from pydantic import AnyHttpUrl
import re
import time
from hashlib import sha256

from fastmcp.server.auth import AccessToken, OAuthProvider
from mcp.server.auth.provider import (
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import ClientRegistrationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from store import base, db, decrypt, encrypt, profile, uid


def put(kind, key, model, ttl):
    now = int(time.time())
    with db() as c:
        c.execute("DELETE FROM oauth WHERE expires<=?", (now,))
        c.execute(
            "INSERT INTO oauth VALUES(?,?,?,?)",
            (
                sha256(key.encode()).hexdigest(),
                kind,
                encrypt(model.model_dump(mode="json")),
                now + ttl,
            ),
        )


def get(kind, key, cls, consume=False):
    sql = "DELETE FROM oauth" if consume else "SELECT data FROM oauth"
    sql += " WHERE id=? AND kind=? AND expires>?"
    if consume:
        sql += " RETURNING data"
    with db() as c:
        row = c.execute(
            sql, (sha256(key.encode()).hexdigest(), kind, time.time())
        ).fetchone()
        if row:
            return cls.model_validate(decrypt(row[0]))


def consent(key, pid, owner):
    if not profile(pid, owner):
        raise ValueError()
    pending = get("pending", key, Pending, True)
    if not pending:
        raise ValueError()
    code = uid()
    put(
        "code",
        code,
        AuthorizationCode(
            **pending.model_dump(exclude={"state", "scopes"}),
            subject=pid,
            scopes=pending.scopes or [],
            code=code,
            expires_at=time.time() + 90,
        ),
        90,
    )
    return construct_redirect_uri(
        str(pending.redirect_uri), code=code, state=pending.state, iss=str(AnyHttpUrl(base))
    )


def rotation(token, client, consume=False):
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        digest = sha256(token.encode()).hexdigest()
        row = c.execute(
            "SELECT * FROM rotations WHERE digest=? AND client=? AND expires>?",
            (digest, client, time.time()),
        ).fetchone()
        if not row:
            return None
        if row["used"]:
            c.execute("UPDATE rotations SET used=2 WHERE family=?", (row["family"],))
            return None
        if consume:
            c.execute("UPDATE rotations SET used=1 WHERE digest=?", (digest,))
        return row["family"]


CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"


def provider_for(uri):
    url = str(uri)
    if url == CLAUDE_CALLBACK:
        return "Claude"
    if re.fullmatch(
        r"https://chatgpt\.com/(connector_platform_oauth_redirect|connector/oauth/[\w-]+)",
        url,
    ):
        return "ChatGPT"
    if re.fullmatch(
        r"http://127\.0\.0\.1(?::[1-9][0-9]{0,4})?/callback(?:/[A-Za-z0-9_-]{1,128})?",
        url,
    ):
        return "lokálnu aplikáciu (Codex)"
    return None


class Pending(AuthorizationParams):
    client_id: str


class MailAuth(OAuthProvider):
    def __init__(self):
        super().__init__(
            base_url=base,
            client_registration_options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=["mail", "offline_access"],
                default_scopes=["mail"],
            ),
        )

    async def get_client(self, client_id):
        return get("client", client_id, OAuthClientInformationFull)

    async def register_client(self, client_info):
        for url in client_info.redirect_uris:
            if not provider_for(url):
                raise RegistrationError("invalid_redirect_uri")
        put("client", client_info.client_id, client_info, 365 * 86400)

    async def authorize(self, client, params):
        if not provider_for(params.redirect_uri):
            raise AuthorizeError("invalid_request")
        if params.resource and params.resource.rstrip("/") != base + "/mcp":
            raise AuthorizeError("invalid_request")
        key = uid()
        put(
            "pending",
            key,
            Pending(**params.model_dump(), client_id=client.client_id),
            600,
        )
        return base + "/?request=" + key

    async def load_authorization_code(self, client, authorization_code):
        return get("code", authorization_code, AuthorizationCode)

    async def load_refresh_token(self, client, refresh_token):
        if rotation(refresh_token, client.client_id):
            return get("refresh", refresh_token, RefreshToken)

    async def load_access_token(self, token):
        obj = get("access", token, AccessToken)
        if obj and profile(obj.claims["profile"]):
            with db() as c:
                if c.execute(
                    "SELECT 1 FROM rotations WHERE family=? AND used=0 AND expires>?",
                    (obj.claims.get("family"), time.time()),
                ).fetchone():
                    return obj

    def issue(self, client, grant, scopes, family=None):
        if (
            not grant
            or grant.client_id != client.client_id
            or not profile(grant.subject)
        ):
            raise TokenError("invalid_grant")
        now = int(time.time())
        args = dict(
            client_id=client.client_id,
            scopes=scopes,
            resource=base + "/mcp",
            subject=grant.subject,
        )
        access, refresh = uid(), uid()
        with db() as c:
            c.execute("DELETE FROM rotations WHERE expires<=?", (now,))
            if (
                family
                and not c.execute(
                    "SELECT 1 FROM rotations WHERE family=? AND used=1", (family,)
                ).fetchone()
            ):
                raise TokenError("invalid_grant")
            family = family or uid()
            c.execute(
                "INSERT INTO rotations VALUES(?,?,?,0,?)",
                (
                    sha256(refresh.encode()).hexdigest(),
                    family,
                    client.client_id,
                    now + 2592000,
                ),
            )
        put(
            "access",
            access,
            AccessToken(
                **args,
                token=access,
                expires_at=now + 3600,
                claims={"profile": grant.subject, "family": family},
            ),
            3600,
        )
        put(
            "refresh",
            refresh,
            RefreshToken(**args, token=refresh, expires_at=now + 2592000),
            2592000,
        )
        return OAuthToken(
            access_token=access,
            refresh_token=refresh,
            expires_in=3600,
            scope=" ".join(scopes),
        )

    async def exchange_authorization_code(self, client, authorization_code):
        return self.issue(
            client,
            get("code", authorization_code.code, AuthorizationCode, True),
            authorization_code.scopes,
        )

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        family = rotation(refresh_token.token, client.client_id, True)
        if not family:
            raise TokenError("invalid_grant")
        return self.issue(
            client,
            get("refresh", refresh_token.token, RefreshToken, True),
            scopes or refresh_token.scopes,
            family,
        )

    async def revoke_token(self, token):
        get("access", token.token, AccessToken, True)
        get("refresh", token.token, RefreshToken, True)
