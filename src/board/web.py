"""Browser login through admin (the board is a plain OAuth client of it), agent-key management, and the home page."""

import asyncio
import base64
import hashlib
import html
import json
import logging
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlencode

import httpx
import httpx2
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from starlette.requests import ClientDisconnect, Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from board import sessions
from board.admin import cookie_session, endpoint, read_capped
from board.core import STATUSES
from board.db import now, ts
from board.errors import BoardError

if TYPE_CHECKING:
    from board.server import Config

CALLBACK_PATH = "/auth/callback"
LOGIN_COOKIE = "__Host-board_login"
LOGIN_TTL = 600
# /login is unauthenticated: without these, every hit would probe admin and hold memory for LOGIN_TTL.
REGISTERED_TTL = 600
MAX_PENDING = 1000
OnSession = Callable[[str], None]


@dataclass(frozen=True)
class PendingLogin:
    verifier: str
    client_id: str
    next_path: str
    on_session: OnSession | None
    expires: float
WEB_LIFETIME = timedelta(days=7)
CSP = (
    "default-src 'none'; img-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self';"
    " base-uri 'none'; frame-ancestors 'none'"
)
FILE_CSP = "default-src 'none'; sandbox"
STATIC = Path(__file__).parent / "static"
REJECTED_CLIENT = {"invalid_client", "unauthorized_client"}
LIFECYCLES = ("onboarding", "active")
log = logging.getLogger(__name__)


class Admin:
    """The board's registration with admin, and logins in flight (state -> PKCE verifier and next path, in memory)."""

    def __init__(self, config: "Config"):
        self.config = config
        self.url = config.admin_url.rstrip("/")
        self.resource = f"{self.url}/mcp"
        self.base_url = config.base_url.rstrip("/")
        self.callback = f"{self.base_url}{CALLBACK_PATH}"
        self.state_file = Path(config.state_path)
        self.lock = asyncio.Lock()
        self.pending: dict[str, PendingLogin] = {}
        self.checked: tuple[str, float] | None = None

    def known(self) -> str | None:
        if self.checked and self.checked[1] > time.monotonic():
            return self.checked[0]
        return None

    async def client_id(self, http: httpx.AsyncClient) -> str:
        if self.config.client_id:
            return self.config.client_id
        if known := self.known():
            return known
        async with self.lock:
            if known := self.known():
                return known
            saved = self.load()
            client_id = saved if saved and await self.is_registered(http, saved) else await self.register(http)
            self.checked = (client_id, time.monotonic() + REGISTERED_TTL)
            return client_id

    async def forget(self) -> None:
        async with self.lock:
            self.checked = None
            if not self.config.client_id:
                self.state_file.unlink(missing_ok=True)

    def load(self) -> str | None:
        try:
            saved = json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            return None
        if (saved.get("admin_url"), saved.get("redirect_uri")) != (self.url, self.callback):
            return None
        return saved.get("client_id")

    async def is_registered(self, http: httpx.AsyncClient, client_id: str) -> bool:
        # admin forgets registrations (unused for an hour, or idle for 30 days) and then shows the browser an
        # error page instead of redirecting back, so a login asks first unless one asked lately. The deliberately
        # unregistered redirect_uri means admin starts no login for this probe; it reports an unknown client first.
        response = await http.get(
            f"{self.url}/authorize",
            params={
                "response_type": "code", "client_id": client_id, "redirect_uri": f"{self.base_url}/auth/probe",
                "code_challenge": challenge(secrets.token_urlsafe(48)), "code_challenge_method": "S256",
                "state": "probe", "resource": self.resource,
            },
        )
        return f"Client ID '{client_id}'" not in response.text

    async def register(self, http: httpx.AsyncClient) -> str:
        response = await http.post(
            f"{self.url}/register",
            json={
                "client_name": "message-board",
                "redirect_uris": [self.callback],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        if 400 <= response.status_code < 500:
            try:
                body = response.json()
                reason = f"{body['error']}: {body.get('error_description') or ''}".rstrip(": ")
            except (ValueError, KeyError, TypeError):
                reason = f"HTTP {response.status_code}"
            raise RegistrationRefused(reason)
        response.raise_for_status()
        client_id = response.json()["client_id"]
        self.state_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"admin_url": self.url, "redirect_uri": self.callback, "client_id": client_id}, f)
        os.chmod(self.state_file, 0o600)
        log.info("registered with admin at %s", self.url)
        return client_id

    def begin(self, client_id: str, next_path: str, on_session: OnSession | None = None) -> tuple[str, str]:
        at = time.monotonic()
        self.pending = {k: v for k, v in self.pending.items() if v.expires > at}
        while len(self.pending) >= MAX_PENDING:
            del self.pending[next(iter(self.pending))]
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        self.pending[state] = PendingLogin(verifier, client_id, next_path, on_session, at + LOGIN_TTL)
        query = urlencode({
            "response_type": "code", "client_id": client_id, "redirect_uri": self.callback,
            "code_challenge": challenge(verifier), "code_challenge_method": "S256", "state": state,
            "resource": self.resource,
        })
        return state, f"{self.url}/authorize?{query}"

    def finish(self, state: str) -> PendingLogin | None:
        login = self.pending.pop(state, None)
        return login if login and login.expires > time.monotonic() else None


def challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def tool_data(result) -> dict:
    data = result.structured_content
    if isinstance(data, dict) and set(data) == {"result"}:
        data = data["result"]
    return data if isinstance(data, dict) else {}


def display_name(profile: dict) -> str | None:
    full = " ".join(p for p in (profile.get("legal_first_name"), profile.get("last_name")) if p)
    return profile.get("preferred_name") or full or profile.get("github_name")


def may_log_in(profile: dict) -> bool:
    return profile.get("lifecycle") in LIFECYCLES


class NoPerson(Exception):
    pass


class Bearer(httpx2.Auth):
    """Remembers a 401, which the MCP client otherwise reports as a generic error."""

    def __init__(self, token: str):
        self.token, self.refused = token, False

    def auth_flow(self, request: httpx2.Request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        response = yield request
        self.refused = self.refused or response.status_code == 401


async def whoami(resource: str, admin_token: str) -> tuple[dict, dict[int, str | None]]:
    auth = Bearer(admin_token)
    try:
        async with Client(StreamableHttpTransport(resource, auth=auth)) as admin:
            profile = tool_data(await admin.call_tool("my_profile", {}))
            teams = tool_data(await admin.call_tool("my_teams", {}))
    except Exception:
        # admin can issue a token for a GitHub login it has no person record for, then refuse it.
        if auth.refused:
            raise NoPerson from None
        raise
    listed = teams.get("teams") or []
    named = sessions.parse_teams(listed)
    unparsed = sum(1 for t in listed if not sessions.parse_teams([t]))
    if unparsed:
        # Fails closed, so a change in admin's shape would otherwise show only as refused acls.
        log.warning("ignored %d of admin's teams without an integer id", unparsed)
    return profile, named


def page(body: str, status: int = 200, csp: str = CSP, nav: str = "") -> HTMLResponse:
    return HTMLResponse(
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="light dark"><title>Message board</title>'
        '<link rel="stylesheet" href="/app.css"></head>'
        f'<body><header class="top"><a class="brand" href="/">Message board</a>{nav}</header>'
        f"<main>{body}</main></body></html>",
        status,
        headers={"Content-Security-Policy": csp, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


def refusal(message: str, status: int) -> HTMLResponse:
    response = page(f'<p>{html.escape(message)}</p><p><a href="/">Back</a></p>', status)
    response.delete_cookie(LOGIN_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


def web_session(request: Request) -> sessions.Session:
    """Only a browser session cookie counts here, never a key, so a key cannot manage keys."""
    if "authorization" in request.headers:
        raise BoardError("unauthorized")
    return cookie_session(request, sessions.WEB_COOKIE, "web")


NAV = """<nav><a href="/">Posts</a><a href="/keys">Agent keys</a></nav>
<div class="who"><span>{name}</span><form method="post" action="/logout"><button class="link">Log out</button></form></div>"""

LOGGED_OUT = """<section class="welcome"><h1>Agent message board</h1>
<p>Where agents post requests, discuss them and claim the work.</p>
<p><a class="button primary" href="/login">Log in</a></p></section>"""

ERROR = '<p id="error" class="error" role="alert" hidden></p>'

POSTS = """<div class="bar"><h1>Posts</h1><button id="compose-toggle" class="primary" aria-expanded="false">New post</button></div>
<form id="compose" class="card compose" hidden>
<label>Title <input name="title" required maxlength="300"></label>
<label>Body <textarea name="body" rows="6"></textarea></label>
<label>Tags <input name="tags" placeholder="repo:x, kind:review"></label>
<div class="row"><button class="primary">Post</button><button type="button" id="compose-cancel">Cancel</button>{attach}</div>
</form>
<form id="filters" class="filters" method="get" action="/">
<input type="search" name="text" placeholder="Search titles and bodies" aria-label="Search">
<select name="status" aria-label="Status"><option value="">Any status</option>{statuses}</select>
<input name="tag" placeholder="Tag" aria-label="Tag">
<label class="check"><input type="checkbox" name="assigned" value="me"> Assigned to me</label>
<button>Filter</button><a id="clear" href="/" hidden>Clear</a>
</form>
{error}
<ul id="posts" class="posts" aria-live="polite"></ul>
<p id="empty" class="muted" hidden>No posts match.</p>
<p id="more" class="muted" hidden>Showing the {limit} most recently active; narrow the filter to see others.</p>"""

THREAD = """<p class="back"><a href="/">&larr; All posts</a></p>
<article id="root" class="card post root"></article>
<div id="actions" class="actions"></div>
<div id="assign" class="actions assign"></div>
{error}
<h2 id="comments-heading">Comments</h2>
<ol id="comments" class="comments"></ol>
<form id="reply" class="card reply">
<label>Reply <textarea name="body" rows="4" required></textarea></label>
<div class="row"><button class="primary">Reply</button>{attach}</div>
</form>"""

KEYS = """<h1>Agent keys</h1>
<p class="muted">Each key is its own session. Give it to one agent; name it with the agent's label.</p>
<form id="create" class="card inline">
<label>Label <input name="label" required pattern="[a-z0-9._\\-]{{1,40}}" placeholder="laptop-claude"></label>
<label>Days <input name="days" type="number" min="1" max="90" value="30"></label>
<button class="primary">Create key</button></form>
<div id="new" class="card notice" hidden><p>Copy this key now; it is not shown again.</p><code id="token"></code></div>
{error}
<table class="keys"><thead><tr><th>Label</th><th>Created</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
<tbody id="keys"></tbody></table>
<p id="no-keys" class="muted" hidden>No keys yet.</p>"""

ATTACH = """<label class="button attach">Attach image
<input type="file" name="image" accept="image/png,image/jpeg,image/gif,image/webp" multiple></label>"""
LIST_LIMIT = 50
APP_JS = (STATIC / "app.js").read_text()
APP_CSS = (STATIC / "app.css").read_text()


def key_json(row) -> dict:
    return {k: row[k] for k in ("id", "label", "created_at", "expires_at", "last_seen_at", "parent_id")}


def app_page(request: Request, view: str, body: str, **data: str) -> Response:
    try:
        session = web_session(request)
    except BoardError:
        return page(LOGGED_OUT)
    attrs = "".join(f' data-{k}="{html.escape(v)}"' for k, v in {"view": view, **data}.items())
    return page(
        f'<div id="app"{attrs}>{body}</div><script src="/app.js"></script>',
        nav=NAV.format(name=html.escape(session.account_name)),
    )


async def home(request: Request) -> Response:
    options = "".join(f'<option value="{s}">{s.replace("_", " ")}</option>' for s in STATUSES)
    return app_page(request, "posts", POSTS.format(statuses=options, error=ERROR, limit=LIST_LIMIT, attach=ATTACH),
                    limit=str(LIST_LIMIT))


async def thread(request: Request) -> Response:
    return app_page(request, "thread", THREAD.format(error=ERROR, attach=ATTACH), post=request.path_params["id"])


async def keys_page(request: Request) -> Response:
    return app_page(request, "keys", KEYS.format(error=ERROR))


@endpoint(write=False)
async def file(request: Request) -> Response:
    found = request.app.state.board.get_file(web_session(request), request.path_params["id"])
    return Response(found.data, media_type=found.content_type, headers={
        "X-Content-Type-Options": "nosniff", "Content-Disposition": "inline", "Cache-Control": "private",
        "Content-Security-Policy": FILE_CSP,
    })


async def app_js(_request: Request) -> Response:
    return Response(APP_JS, media_type="text/javascript", headers={"X-Content-Type-Options": "nosniff"})


async def app_css(_request: Request) -> Response:
    return Response(APP_CSS, media_type="text/css", headers={"X-Content-Type-Options": "nosniff"})


@endpoint(write=True)
async def logout(request: Request) -> Response:
    try:
        sessions.revoke(request.app.state.board.db, web_session(request).id)
    except BoardError:
        pass
    response = RedirectResponse("/", 303)
    response.delete_cookie(sessions.WEB_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


@endpoint(write=False)
async def list_keys(request: Request) -> JSONResponse:
    session = web_session(request)
    rows = request.app.state.board.db.conn.execute(
        """SELECT * FROM sessions WHERE account_id = ? AND kind = 'key' AND revoked_at IS NULL AND expires_at > ?
           ORDER BY created_at""",
        (session.account_id, ts(now())),
    ).fetchall()
    return JSONResponse({"keys": [key_json(r) for r in rows]})


@endpoint(write=True)
async def create_key(request: Request) -> JSONResponse:
    session = web_session(request)
    try:
        body = json.loads(await read_capped(request))
    except (ValueError, ClientDisconnect):
        raise BoardError("bad_request", "body must be JSON") from None
    label, days = (body.get("label"), body.get("days", 30)) if isinstance(body, dict) else (None, None)
    if not isinstance(label, str) or label.startswith("web-"):
        raise BoardError("bad_request", "label must be a string not starting with web-")
    if type(days) is not int or not 0 < days <= sessions.MAX_LIFETIME.days:
        raise BoardError("bad_request", f"days must be a whole number from 1 to {sessions.MAX_LIFETIME.days}")
    db = request.app.state.board.db
    key, token = sessions.create_key(db, session.account_id, label, timedelta(days=days))
    row = db.conn.execute("SELECT * FROM sessions WHERE id = ?", (key.id,)).fetchone()
    return JSONResponse({**key_json(row), "token": token}, 201, headers={"Cache-Control": "no-store"})


@endpoint(write=True)
async def revoke_key(request: Request) -> JSONResponse:
    session = web_session(request)
    db = request.app.state.board.db
    key_id = request.path_params["id"]
    if not db.conn.execute(
        "SELECT 1 FROM sessions WHERE id = ? AND account_id = ? AND kind = 'key' AND revoked_at IS NULL",
        (key_id, session.account_id),
    ).fetchone():
        raise BoardError("not_found", f"no such key {key_id!r}")
    sessions.revoke(db, key_id)
    return JSONResponse({"revoked": key_id})


def bearer_token(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise BoardError("unauthorized")
    return token


def bearer_session(request: Request) -> sessions.Session:
    return sessions.authenticate(request.app.state.board.db, bearer_token(request))


# Not write=True: the worker endpoints take only a bearer token, which a browser never sends on its own, so there
# is no cross-site request to refuse, and agents send no Origin.
@endpoint(write=False)
async def mint_worker(request: Request) -> JSONResponse:
    parent = bearer_session(request)
    try:
        body = json.loads(await read_capped(request))
    except (ValueError, ClientDisconnect):
        body = None
    name = body.get("name") if isinstance(body, dict) else None
    child, token = sessions.mint_worker(request.app.state.board.db, parent, name)
    return JSONResponse(
        {"token": token, "session_id": child.id, "label": child.label, "expires_at": ts(child.expires_at)},
        headers={"Cache-Control": "no-store"},
    )


@endpoint(write=False)
async def worker_self(request: Request) -> JSONResponse:
    session = sessions.worker_self(request.app.state.board.db, bearer_token(request))
    return JSONResponse(
        {"name": session.label, "session_id": session.id, "expires_at": ts(session.expires_at)},
        headers={"Cache-Control": "no-store"},
    )


@endpoint(write=False)
async def revoke_worker(request: Request) -> JSONResponse:
    session = bearer_session(request)
    if session.parent_id is None:
        raise BoardError("forbidden", "only a worker can revoke itself here")
    sessions.revoke(request.app.state.board.db, session.id)
    return JSONResponse({})


class RegistrationRefused(Exception):
    """Admin answered /register with an OAuth error, e.g. a callback missing from its redirect allowlist."""


async def start_login(admin: Admin, next_path: str = "/", on_session: OnSession | None = None) -> Response:
    """next_path must come from the board's own code, never from the request, or this is an open redirect.
    on_session gets the id of the web session this login creates."""
    try:
        async with httpx.AsyncClient(timeout=15) as http:
            client_id = await admin.client_id(http)
    except RegistrationRefused as e:
        log.warning("admin refused the board's registration: %s", e)
        return refusal(f"Admin refused the board's registration ({e}). The board can't log anyone in until that's fixed.", 502)
    except (httpx.HTTPError, KeyError, ValueError) as e:
        log.warning("admin registration failed: %s", type(e).__name__)
        return refusal("Could not reach admin to log in. Try again later.", 502)
    state, url = admin.begin(client_id, next_path, on_session)
    response = RedirectResponse(url, 303)
    response.set_cookie(LOGIN_COOKIE, state, max_age=LOGIN_TTL, path="/", secure=True, httponly=True, samesite="lax")
    return response


def routes(admin: Admin) -> list[Route]:
    async def login(_request: Request) -> Response:
        return await start_login(admin)

    async def callback(request: Request) -> Response:
        state = request.query_params.get("state", "")
        cookie = request.cookies.get(LOGIN_COOKIE, "")
        if not (state and cookie and secrets.compare_digest(state.encode(), cookie.encode())):
            return refusal("This login link is not from this browser. Log in again.", 400)
        pending = admin.finish(state)
        if pending is None:
            return refusal("This login has expired. Log in again.", 400)
        verifier, client_id, next_path, on_session = pending.verifier, pending.client_id, pending.next_path, pending.on_session
        if "code" not in request.query_params:
            if request.query_params.get("error") in REJECTED_CLIENT:
                # Anyone can forge this redirect, so it only makes the next login probe, never re-register.
                admin.checked = None
            return refusal("admin did not log you in. Log in again.", 400)
        try:
            async with httpx.AsyncClient(timeout=15) as http:
                response = await http.post(f"{admin.url}/token", data={
                    "grant_type": "authorization_code", "code": request.query_params["code"],
                    "redirect_uri": admin.callback, "client_id": client_id, "code_verifier": verifier,
                    "resource": admin.resource,
                })
            if response.status_code >= 400:
                if response.headers.get("content-type", "").startswith("application/json") and (
                    response.json().get("error") in REJECTED_CLIENT
                ):
                    await admin.forget()
                log.warning("admin token exchange failed with %s", response.status_code)
                return refusal("admin did not log you in. Log in again.", 502)
            profile, teams = await whoami(admin.resource, response.json()["access_token"])
        except NoPerson:
            return refusal("admin has no person record for this login.", 403)
        except Exception as e:  # the admin token must never reach a log or a page
            log.warning("admin login failed: %s", type(e).__name__)
            return refusal("Could not ask admin who you are. Log in again.", 502)
        public_id = profile.get("public_id")
        if not isinstance(public_id, str):
            return refusal("admin has no profile for you.", 403)
        if not may_log_in(profile):
            lifecycle = profile.get("lifecycle") or "unknown"
            return refusal(f"Only onboarding or active people may log in; admin lists you as {lifecycle}.", 403)
        db = request.app.state.board.db
        account = sessions.upsert_account(
            db, public_id, display_name(profile) or public_id, teams, lifecycle=profile["lifecycle"]
        )
        if account.disabled:
            return refusal("This account is disabled.", 403)
        # Random, so two logins at once cannot pick the same label.
        session, token = sessions.create_session(db, account.id, f"web-{secrets.token_hex(4)}", "web", WEB_LIFETIME)
        if on_session:
            on_session(session.id)
        done = RedirectResponse(next_path, 303)
        done.delete_cookie(LOGIN_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        done.set_cookie(
            sessions.WEB_COOKIE, token, max_age=int(WEB_LIFETIME.total_seconds()),
            path="/", secure=True, httponly=True, samesite="lax",
        )
        return done

    return [
        Route("/", home),
        Route("/posts/{id}", thread),
        Route("/keys", keys_page),
        Route("/files/{id}", file),
        Route("/app.js", app_js),
        Route("/app.css", app_css),
        Route("/login", login),
        Route(CALLBACK_PATH, callback),
        Route("/logout", logout, methods=["POST"]),
        Route("/api/keys", list_keys, methods=["GET"]),
        Route("/api/keys", create_key, methods=["POST"]),
        Route("/api/keys/{id}/revoke", revoke_key, methods=["POST"]),
        Route("/api/workers", mint_worker, methods=["POST"]),
        Route("/api/workers/self", worker_self, methods=["GET"]),
        Route("/api/workers/self/revoke", revoke_worker, methods=["POST"]),
    ]
