"""The board as the OAuth server for MCP clients. People log in through admin as in web.py, approve the client
on a consent page, and the client gets a board session token, verified like an agent key."""

import hashlib
import hmac
import html
import re
import secrets
import time
from contextvars import ContextVar
from dataclasses import dataclass, replace
from urllib.parse import urlencode, urlsplit

from fastmcp.server.auth.auth import AccessToken, OAuthProvider
from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.provider import (
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.routes import build_metadata, cors_middleware
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route

from board import sessions
from board.admin import check_origin
from board.db import Database, now, ts
from board.errors import BoardError
from board.web import CSP, MAX_PENDING, Admin, page, refusal, start_login, web_session

CONSENT_PATH = "/oauth/consent"
STALE = "This authorization request has expired or was started in another browser. Start again from your MCP client."
REQUEST_TTL = 600
CODE_TTL = 120
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
MAX_CLIENT_NAME = 100
MAX_CLIENT_BYTES = 4096
# Ties an authorization request to the browser that opened /authorize, so a consent link sent to someone else
# (login CSRF) is refused.
BROWSER_COOKIE = "__Host-board_oauth"
browser: ContextVar[str] = ContextVar("browser")


class Client(OAuthClientInformationFull):
    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        # RFC 8252 7.3: a native client picks a free loopback port per login, so the port may differ.
        if redirect_uri is not None and any(loopback_match(str(redirect_uri), str(r)) for r in self.redirect_uris or []):
            return redirect_uri
        return super().validate_redirect_uri(redirect_uri)


@dataclass(frozen=True)
class Pending:
    client: Client
    params: AuthorizationParams
    browser_hash: str
    expires: float
    # Consent needs an admin login made for this request, so admin's teams and lifecycle are read at every MCP
    # login. The ticket only reaches the browser through admin's callback; the session it brings is bound here.
    ticket_hash: str = ""
    session_id: str = ""


class Code(AuthorizationCode):
    account_id: str
    label: str


def loopback_match(asked: str, registered: str) -> bool:
    a, r = urlsplit(asked), urlsplit(registered)
    return (
        r.scheme == "http" and r.hostname in LOOPBACK and "@" not in a.netloc
        and (a.scheme, a.hostname, a.path, a.query) == (r.scheme, r.hostname, r.path, r.query)
    )


def allowed_redirect(uri: str) -> bool:
    parts = urlsplit(uri)
    if "@" in parts.netloc or parts.fragment or not parts.hostname:
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK)


def default_label(db: Database, account_id: str, client_name: str | None) -> str:
    base = re.sub(r"[^a-z0-9._-]+", "-", (client_name or "").lower()).strip("-.")[:40] or "mcp"
    if base.startswith("web-"):
        base = f"mcp-{base}"[:40]
    label, n = base, 1
    while sessions.label_taken(db.conn, account_id, label):
        n += 1
        label = f"{base[:39 - len(str(n))]}-{n}"
    return label


class Provider(OAuthProvider):
    """Clients and codes (hashed) live in SQLite; authorization requests awaiting consent live in memory."""

    def __init__(self, db: Database, admin: Admin):
        super().__init__(base_url=admin.base_url, client_registration_options=ClientRegistrationOptions(enabled=True))
        self.db, self.admin = db, admin
        self.pending: dict[str, Pending] = {}
        self.csrf_key = secrets.token_bytes(32)

    async def get_client(self, client_id: str) -> Client | None:
        row = self.db.conn.execute("SELECT info FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone()
        return Client.model_validate_json(row[0]) if row else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if len(client_info.client_name or "") > MAX_CLIENT_NAME:
            raise RegistrationError("invalid_client_metadata", f"client_name is over {MAX_CLIENT_NAME} characters")
        if len(client_info.model_dump_json()) > MAX_CLIENT_BYTES:
            raise RegistrationError("invalid_client_metadata", f"client metadata is over {MAX_CLIENT_BYTES} bytes")
        for uri in client_info.redirect_uris or []:
            if not allowed_redirect(str(uri)):
                raise RegistrationError("invalid_redirect_uri", "redirect URIs must be https or http on loopback")
        # Public clients only: PKCE binds the code, and a client secret would sit in the database in plaintext.
        # The handler echoes this object, so the client learns of the change.
        client_info.token_endpoint_auth_method = "none"
        client_info.client_secret = client_info.client_secret_expires_at = None
        with self.db.tx() as c:
            c.execute(
                "INSERT INTO oauth_clients (client_id, info, created_at) VALUES (?, ?, ?)",
                (client_info.client_id, client_info.model_dump_json(), ts(now())),
            )

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and params.resource.rstrip("/") != str(self._resource_url).rstrip("/"):
            raise AuthorizeError("invalid_target", f"this server issues tokens only for {self._resource_url}")
        at = time.monotonic()
        self.pending = {k: v for k, v in self.pending.items() if v.expires > at}
        while len(self.pending) >= MAX_PENDING:
            del self.pending[next(iter(self.pending))]
        req = secrets.token_urlsafe(32)
        self.pending[req] = Pending(client, params, sessions.hash_token(browser.get()), at + REQUEST_TTL)
        return f"{self.admin.base_url}{CONSENT_PATH}?{urlencode({'req': req})}"

    async def authorize_endpoint(self, request: Request) -> Response:
        nonce = request.cookies.get(BROWSER_COOKIE) or secrets.token_urlsafe(32)
        reset = browser.set(nonce)
        try:
            response = await AuthorizationHandler(self).handle(request)
        finally:
            browser.reset(reset)
        response.set_cookie(
            BROWSER_COOKIE, nonce, max_age=REQUEST_TTL, path="/", secure=True, httponly=True, samesite="lax"
        )
        return response

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> Code | None:
        row = self.db.conn.execute(
            "SELECT * FROM oauth_codes WHERE code_hash = ? AND client_id = ?",
            (sessions.hash_token(authorization_code), client.client_id),
        ).fetchone()
        if row is None:
            return None
        return Code(
            code=row["code_hash"], scopes=[], expires_at=row["expires_at"], client_id=row["client_id"],
            code_challenge=row["code_challenge"], redirect_uri=AnyUrl(row["redirect_uri"]),
            redirect_uri_provided_explicitly=bool(row["redirect_uri_explicit"]),
            account_id=row["account_id"], label=row["label"],
        )

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: Code) -> OAuthToken:
        with self.db.tx() as c:
            used = c.execute("DELETE FROM oauth_codes WHERE code_hash = ?", (authorization_code.code,)).rowcount
            (disabled,) = c.execute(
                "SELECT disabled FROM accounts WHERE id = ?", (authorization_code.account_id,)
            ).fetchone()
        if not used:
            raise TokenError("invalid_grant", "authorization code already used")
        if disabled:
            raise TokenError("invalid_grant", "account is disabled")
        try:
            _, token = sessions.create_key(self.db, authorization_code.account_id, authorization_code.label)
        except BoardError as e:
            raise TokenError("invalid_grant", str(e)) from None
        return OAuthToken(
            access_token=token, token_type="Bearer", expires_in=int(sessions.KEY_LIFETIME.total_seconds())
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        if not token.startswith("bk_"):
            return None
        try:
            session = sessions.authenticate(self.db, token)
        except BoardError:
            return None
        # Web and admin tokens share the prefix but stay cookie-only, or a session kind could not bound rights.
        if session.kind != "key":
            return None
        # client_id carries the session id: tools find their caller by it.
        return AccessToken(
            token=token, client_id=session.id, scopes=[], expires_at=int(session.expires_at.timestamp())
        )

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        # The SDK's metadata advertises secrets and refresh tokens; the board takes neither.
        metadata = build_metadata(
            self.base_url, None, ClientRegistrationOptions(enabled=True), RevocationOptions()
        )
        metadata.issuer = self.issuer_url
        metadata.token_endpoint_auth_methods_supported = ["none"]
        metadata.grant_types_supported = ["authorization_code"]
        routes = [
            Route(
                route.path, cors_middleware(MetadataHandler(metadata).handle, ["GET", "OPTIONS"]),
                methods=["GET", "OPTIONS"],
            )
            if route.path == "/.well-known/oauth-authorization-server"
            else Route(route.path, self.authorize_endpoint, methods=["GET", "POST"]) if route.path == "/authorize"
            else route
            for route in super().get_routes(mcp_path)
        ]
        return [
            *routes,
            Route(CONSENT_PATH, self.consent_page, methods=["GET"]),
            Route(CONSENT_PATH, self.consent, methods=["POST"]),
        ]

    def live(self, req: object, request: Request) -> Pending | None:
        """The pending request, if it has not expired and this is the browser that opened it."""
        pending = self.pending.get(req) if isinstance(req, str) else None
        if pending is None or pending.expires <= time.monotonic():
            return None
        nonce = request.cookies.get(BROWSER_COOKIE, "")
        return pending if hmac.compare_digest(sessions.hash_token(nonce), pending.browser_hash) else None

    def csrf(self, req: str, session_id: str) -> str:
        return hmac.new(self.csrf_key, f"{req}\0{session_id}".encode(), hashlib.sha256).hexdigest()

    def render(self, req: str, session: sessions.Session, client: Client, params: AuthorizationParams,
               label: str, error: str = "", status: int = 200) -> Response:
        name = html.escape(client.client_name or client.client_id or "An MCP client")
        target = urlsplit(str(params.redirect_uri))
        alert = f'<p role="alert">{html.escape(error)}</p>' if error else ""
        body = f"""<h2>Connect {name}?</h2>{alert}
<p><strong>{name}</strong> wants to use the board as <strong>{html.escape(session.account_name)}</strong>.
Approving sends it a key and returns you to <strong>{html.escape(target.netloc)}</strong>.</p>
<form method="post" action="{CONSENT_PATH}">
<input type="hidden" name="req" value="{html.escape(req)}">
<input type="hidden" name="csrf" value="{self.csrf(req, session.id)}">
<label>Session label <input name="label" value="{html.escape(label)}" required pattern="[a-z0-9._\\-]{{1,40}}"></label>
<button name="action" value="approve">Approve</button> <button name="action" value="deny">Deny</button>
</form>"""
        # Browsers apply form-action to the redirect after the POST too.
        csp = CSP.replace("form-action 'self'", f"form-action 'self' {target.scheme}://{target.netloc}")
        return page(body, status, csp)

    async def consent_page(self, request: Request) -> Response:
        req = request.query_params.get("req", "")
        pending = self.live(req, request)
        if pending is None:
            return refusal(STALE, 403)
        try:
            session = web_session(request)
        except BoardError:
            session = None
        ticket = request.query_params.get("login", "")
        if session is not None and pending.ticket_hash and hmac.compare_digest(
            sessions.hash_token(ticket), pending.ticket_hash
        ):
            pending = self.pending[req] = replace(pending, ticket_hash="", session_id=session.id)
        if session is None or session.id != pending.session_id:
            ticket = secrets.token_urlsafe(32)
            self.pending[req] = replace(pending, ticket_hash=sessions.hash_token(ticket))
            return await start_login(self.admin, f"{CONSENT_PATH}?{urlencode({'req': req, 'login': ticket})}")
        label = default_label(self.db, session.account_id, pending.client.client_name)
        return self.render(req, session, pending.client, pending.params, label)

    async def consent(self, request: Request) -> Response:
        try:
            check_origin(request)
            session = web_session(request)
        except BoardError:
            return refusal("This approval did not come from your board session.", 403)
        form = await request.form()
        req, csrf, label = form.get("req"), form.get("csrf"), form.get("label")
        if not (isinstance(req, str) and isinstance(csrf, str) and hmac.compare_digest(csrf.encode(), self.csrf(req, session.id).encode())):
            return refusal("This approval did not come from your board session.", 403)
        pending = self.live(req, request)
        if pending is None:
            return refusal(STALE, 403)
        client, params = pending.client, pending.params
        redirect = str(params.redirect_uri)
        if form.get("action") != "approve":
            del self.pending[req]
            return RedirectResponse(construct_redirect_uri(redirect, error="access_denied", state=params.state), 303)
        label = label if isinstance(label, str) else ""
        if not sessions.LABEL_RE.fullmatch(label) or label.startswith("web-"):
            return self.render(req, session, client, params, label, "Use 1-40 of a-z 0-9 . _ - not starting web-.", 400)
        if sessions.label_taken(self.db.conn, session.account_id, label):
            return self.render(req, session, client, params, label, f"{label} is in use by a live session.", 400)
        code = secrets.token_urlsafe(32)
        with self.db.tx() as c:
            c.execute("DELETE FROM oauth_codes WHERE expires_at < ?", (time.time(),))
            c.execute(
                """INSERT INTO oauth_codes (code_hash, client_id, redirect_uri, redirect_uri_explicit, code_challenge,
                   account_id, label, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (sessions.hash_token(code), client.client_id, redirect, params.redirect_uri_provided_explicitly,
                 params.code_challenge, session.account_id, label, time.time() + CODE_TTL),
            )
        del self.pending[req]
        return RedirectResponse(construct_redirect_uri(redirect, code=code, state=params.state), 303)
