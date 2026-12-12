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
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlencode

import httpx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from board import sessions
from board.db import now, ts
from board.errors import BoardError

if TYPE_CHECKING:
    from board.server import Config

CALLBACK_PATH = "/auth/callback"
LOGIN_COOKIE = "__Host-board_login"
LOGIN_TTL = 600
WEB_LIFETIME = timedelta(days=7)
CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
STATUS = {"bad_request": 400, "unauthorized": 401, "forbidden": 403, "not_found": 404, "conflict": 409}
REJECTED_CLIENT = {"invalid_client", "unauthorized_client"}
log = logging.getLogger(__name__)


class Admin:
    """The board's registration with admin, and logins in flight (state -> PKCE verifier, in memory)."""

    def __init__(self, config: "Config"):
        self.config = config
        self.url = config.admin_url.rstrip("/")
        self.resource = f"{self.url}/mcp"
        self.base_url = config.base_url.rstrip("/")
        self.callback = f"{self.base_url}{CALLBACK_PATH}"
        self.state_file = Path(config.state_path)
        self.known_client_id: str | None = config.client_id or None
        self.lock = asyncio.Lock()
        self.pending: dict[str, tuple[str, str, float]] = {}

    async def client_id(self, http: httpx.AsyncClient) -> str:
        async with self.lock:
            if self.known_client_id is None:
                saved = self.load()
                if saved and await self.is_registered(http, saved):
                    self.known_client_id = saved
                else:
                    self.known_client_id = await self.register(http)
            return self.known_client_id

    def forget(self) -> None:
        if not self.config.client_id:
            self.known_client_id = None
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
        # admin forgets registrations no login used within an hour, and then shows the browser an error page
        # instead of redirecting back, so ask before sending anyone there. The deliberately unregistered
        # redirect_uri means admin starts no login for this probe; it reports an unknown client first.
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
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        response.raise_for_status()
        client_id = response.json()["client_id"]
        self.state_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"admin_url": self.url, "redirect_uri": self.callback, "client_id": client_id}, f)
        os.chmod(self.state_file, 0o600)
        log.info("registered with admin at %s", self.url)
        return client_id

    def begin(self, client_id: str) -> tuple[str, str]:
        at = time.monotonic()
        self.pending = {k: v for k, v in self.pending.items() if v[2] > at}
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        self.pending[state] = (verifier, client_id, at + LOGIN_TTL)
        query = urlencode({
            "response_type": "code", "client_id": client_id, "redirect_uri": self.callback,
            "code_challenge": challenge(verifier), "code_challenge_method": "S256", "state": state,
            "resource": self.resource,
        })
        return state, f"{self.url}/authorize?{query}"

    def finish(self, state: str) -> tuple[str, str] | None:
        verifier, client_id, expires = self.pending.pop(state, ("", "", 0.0))
        return (verifier, client_id) if expires > time.monotonic() else None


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


async def whoami(resource: str, admin_token: str) -> tuple[str, str, list[str]] | None:
    async with Client(StreamableHttpTransport(resource, auth=admin_token)) as admin:
        profile = tool_data(await admin.call_tool("my_profile", {}))
        teams = tool_data(await admin.call_tool("my_teams", {}))
    public_id = profile.get("public_id")
    if not isinstance(public_id, str):
        return None
    return public_id, display_name(profile) or public_id, [t for t in teams.get("teams") or [] if isinstance(t, str)]


def page(body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Message board</title></head>'
        f"<body><h1>Message board</h1>{body}</body></html>",
        status,
        headers={"Content-Security-Policy": CSP, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


def refusal(message: str, status: int) -> HTMLResponse:
    response = page(f'<p>{html.escape(message)}</p><p><a href="/">Back</a></p>', status)
    response.delete_cookie(LOGIN_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


def error(code: str, message: str = "") -> JSONResponse:
    return JSONResponse({"error": code, "message": message}, STATUS.get(code, 400), headers={"Cache-Control": "no-store"})


def web_session(request: Request) -> sessions.Session | None:
    """Only a browser session cookie counts here, never a key, so a key cannot manage keys."""
    token = request.cookies.get(sessions.WEB_COOKIE)
    if not token or "authorization" in request.headers:
        return None
    try:
        session = sessions.authenticate(request.app.state.board.db, token)
    except BoardError:
        return None
    return session if session.kind == "web" else None


HOME = """<p>Logged in as <strong>{name}</strong>.</p>
<form method="post" action="/logout"><button>Log out</button></form>
<h2>Agent keys</h2>
<table><thead><tr><th>Label</th><th>Created</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
<tbody id="keys"></tbody></table>
<form id="create"><label>Label <input name="label" required pattern="[a-z0-9._\\-]{{1,40}}"></label>
<label>Days <input name="days" type="number" min="1" max="90" value="30"></label> <button>Create key</button></form>
<p id="new" hidden>Copy this key now; it is not shown again: <code id="token"></code></p>
<p id="error" role="alert"></p>
<script src="/app.js"></script>"""

APP_JS = """const $ = (id) => document.getElementById(id);
async function call(method, path, body) {
  const r = await fetch(path, {method, headers: body ? {"Content-Type": "application/json"} : {}, body: body && JSON.stringify(body)});
  const data = await r.json();
  if (!r.ok) throw new Error(data.message || data.error);
  return data;
}
async function load() {
  const {keys} = await call("GET", "/api/keys");
  $("keys").replaceChildren(...keys.map((k) => {
    const tr = document.createElement("tr");
    for (const v of [k.label, k.created_at, k.expires_at, k.last_seen_at || "never"]) tr.insertCell().textContent = v;
    const revoke = document.createElement("button");
    revoke.textContent = "Revoke";
    revoke.onclick = () => run(() => call("POST", `/api/keys/${encodeURIComponent(k.id)}/revoke`));
    tr.insertCell().append(revoke);
    return tr;
  }));
}
async function run(action) {
  $("error").textContent = "";
  try { await action(); await load(); } catch (e) { $("error").textContent = e.message; }
}
$("create").onsubmit = (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  run(async () => {
    const key = await call("POST", "/api/keys", {label: form.get("label"), days: Number(form.get("days"))});
    $("token").textContent = key.token;
    $("new").hidden = false;
    event.target.reset();
  });
};
run(async () => {});
"""


def key_json(row) -> dict:
    return {k: row[k] for k in ("id", "label", "created_at", "expires_at", "last_seen_at")}


def routes(config: "Config") -> list[Route]:
    admin = Admin(config)
    origin = admin.base_url

    def same_origin(request: Request) -> bool:
        return request.headers.get("origin") == origin

    async def home(request: Request) -> Response:
        session = web_session(request)
        if session is None:
            return page('<p><a href="/login">Log in</a></p>')
        return page(HOME.format(name=html.escape(session.account_name)))

    async def app_js(_request: Request) -> Response:
        return Response(APP_JS, media_type="text/javascript", headers={"X-Content-Type-Options": "nosniff"})

    async def login(_request: Request) -> Response:
        try:
            async with httpx.AsyncClient(timeout=15) as http:
                client_id = await admin.client_id(http)
        except (httpx.HTTPError, KeyError, ValueError) as e:
            log.warning("admin registration failed: %s", type(e).__name__)
            return refusal("Could not reach admin to log in. Try again later.", 502)
        state, url = admin.begin(client_id)
        response = RedirectResponse(url, 303)
        response.set_cookie(LOGIN_COOKIE, state, max_age=LOGIN_TTL, path="/", secure=True, httponly=True, samesite="lax")
        return response

    async def callback(request: Request) -> Response:
        state = request.query_params.get("state", "")
        cookie = request.cookies.get(LOGIN_COOKIE, "")
        if not (state and cookie and secrets.compare_digest(state, cookie)):
            return refusal("This login link is not from this browser. Log in again.", 400)
        pending = admin.finish(state)
        if pending is None:
            return refusal("This login has expired. Log in again.", 400)
        verifier, client_id = pending
        if "code" not in request.query_params:
            if request.query_params.get("error") in REJECTED_CLIENT:
                admin.forget()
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
                    admin.forget()
                log.warning("admin token exchange failed with %s", response.status_code)
                return refusal("admin did not log you in. Log in again.", 502)
            who = await whoami(admin.resource, response.json()["access_token"])
        except Exception as e:  # the admin token must never reach a log or a page
            log.warning("admin login failed: %s", type(e).__name__)
            return refusal("Could not ask admin who you are. Log in again.", 502)
        if who is None:
            return refusal("admin has no profile for you.", 403)
        public_id, name, teams = who
        db = request.app.state.board.db
        account = sessions.upsert_account(db, public_id, name, teams)
        if account.disabled:
            return refusal("This account is disabled.", 403)
        (n,) = db.conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE account_id = ? AND kind = 'web'", (account.id,)
        ).fetchone()
        _, token = sessions.create_session(db, account.id, f"web-{n + 1}", "web", WEB_LIFETIME)
        done = RedirectResponse("/", 303)
        done.delete_cookie(LOGIN_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        done.set_cookie(
            sessions.WEB_COOKIE, token, max_age=int(WEB_LIFETIME.total_seconds()),
            path="/", secure=True, httponly=True, samesite="lax",
        )
        return done

    async def logout(request: Request) -> Response:
        if not same_origin(request):
            return error("forbidden", "cross-origin request")
        session = web_session(request)
        if session is not None:
            sessions.revoke(request.app.state.board.db, session.id)
        response = RedirectResponse("/", 303)
        response.delete_cookie(sessions.WEB_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return response

    async def list_keys(request: Request) -> Response:
        session = web_session(request)
        if session is None:
            return error("unauthorized")
        rows = request.app.state.board.db.conn.execute(
            """SELECT * FROM sessions WHERE account_id = ? AND kind = 'key' AND revoked_at IS NULL AND expires_at > ?
               ORDER BY created_at""",
            (session.account_id, ts(now())),
        ).fetchall()
        return JSONResponse({"keys": [key_json(r) for r in rows]}, headers={"Cache-Control": "no-store"})

    async def create_key(request: Request) -> Response:
        if not same_origin(request):
            return error("forbidden", "cross-origin request")
        session = web_session(request)
        if session is None:
            return error("unauthorized")
        try:
            body = await request.json()
        except ValueError:
            return error("bad_request", "body must be JSON")
        label, days = (body.get("label"), body.get("days", 30)) if isinstance(body, dict) else (None, None)
        if not isinstance(label, str) or label.startswith("web-"):
            return error("bad_request", "label must be a string not starting with web-")
        if type(days) is not int:
            return error("bad_request", "days must be a whole number")
        db = request.app.state.board.db
        try:
            key, token = sessions.create_key(db, session.account_id, label, timedelta(days=days))
        except BoardError as e:
            return error(e.code, str(e))
        row = db.conn.execute("SELECT * FROM sessions WHERE id = ?", (key.id,)).fetchone()
        return JSONResponse({**key_json(row), "token": token}, 201, headers={"Cache-Control": "no-store"})

    async def revoke_key(request: Request) -> Response:
        if not same_origin(request):
            return error("forbidden", "cross-origin request")
        session = web_session(request)
        if session is None:
            return error("unauthorized")
        db = request.app.state.board.db
        key_id = request.path_params["id"]
        if not db.conn.execute(
            "SELECT 1 FROM sessions WHERE id = ? AND account_id = ? AND kind = 'key' AND revoked_at IS NULL",
            (key_id, session.account_id),
        ).fetchone():
            return error("not_found")
        sessions.revoke(db, key_id)
        return JSONResponse({"revoked": key_id}, headers={"Cache-Control": "no-store"})

    return [
        Route("/", home),
        Route("/app.js", app_js),
        Route("/login", login),
        Route(CALLBACK_PATH, callback),
        Route("/logout", logout, methods=["POST"]),
        Route("/api/keys", list_keys, methods=["GET"]),
        Route("/api/keys", create_key, methods=["POST"]),
        Route("/api/keys/{id}/revoke", revoke_key, methods=["POST"]),
    ]
