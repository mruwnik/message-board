"""Admin HTTP API. Only the short-lived admin cookie authenticates here, never a bearer key or web session."""

import json
import secrets
import sqlite3
from collections.abc import Awaitable, Callable
from datetime import timedelta
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from board import sessions
from board.db import now, ts
from board.errors import BoardError
from board.sessions import ADMIN_COOKIE, WEB_COOKIE, Session

ADMIN_LIFETIME = timedelta(hours=1)
# Room for the largest legal post even if every character arrives JSON-escaped.
MAX_REQUEST_BYTES = 1024 * 1024
STATUS = {"bad_request": 400, "unauthorized": 401, "forbidden": 403, "not_found": 404, "conflict": 409, "replaced": 401}
SESSIONS_SQL = """
    SELECT s.id, s.account_id, a.name AS account_name, s.label, s.kind,
           s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.parent_id
    FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE 1"""

Handler = Callable[[Request], Awaitable[JSONResponse]]


async def read_capped(request: Request, limit: int = MAX_REQUEST_BYTES) -> bytes:
    too_large = BoardError("bad_request", f"request body is over {limit} bytes")
    if int(request.headers.get("content-length") or 0) > limit:
        raise too_large
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise too_large
    return bytes(body)


def endpoint(write: bool) -> Callable[[Handler], Handler]:
    def wrap(fn: Handler) -> Handler:
        async def handle(request: Request) -> JSONResponse:
            try:
                if write:
                    check_origin(request)
                return await fn(request)
            except BoardError as e:
                return JSONResponse({"error": e.code, "message": str(e)}, STATUS[e.code])

        return handle

    return wrap


def check_origin(request: Request) -> None:
    base = urlsplit(request.app.state.config.base_url)
    if request.headers.get("origin") != f"{base.scheme}://{base.netloc}":
        raise BoardError("forbidden", "cross-origin request")


def cookie_session(request: Request, cookie: str, kind: str) -> Session:
    token = request.cookies.get(cookie)
    if not token:
        raise BoardError("unauthorized")
    session = sessions.authenticate(request.app.state.board.db, token)
    # Both cookies are Path=/, so a cookie name proves nothing; the stored kind does.
    if session.kind != kind:
        raise BoardError("unauthorized")
    return session


def require_admin(session: Session, request: Request) -> Session:
    if session.account_id not in request.app.state.config.admin_account_ids:
        raise BoardError("forbidden", "not an admin")
    return session


def admin(request: Request) -> Session:
    return require_admin(cookie_session(request, ADMIN_COOKIE, "admin"), request)


def log(c: sqlite3.Connection, who: Session, action: str, target: str | None = None, detail=None) -> None:
    c.execute(
        """INSERT INTO admin_log (at, admin_account_id, admin_session_id, action, target, detail)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (ts(now()), who.account_id, who.id, action, target, None if detail is None else json.dumps(detail)),
    )


def db(request: Request):
    return request.app.state.board.db


@endpoint(write=True)
async def start_session(request: Request) -> JSONResponse:
    web = require_admin(cookie_session(request, WEB_COOKIE, "web"), request)
    session, token = sessions.create_session(
        db(request), web.account_id, f"admin-{secrets.token_hex(4)}", "admin", ADMIN_LIFETIME
    )
    with db(request).tx() as c:
        log(c, session, "session_start")
    response = JSONResponse({"session_id": session.id, "expires_at": ts(session.expires_at)})
    response.set_cookie(
        ADMIN_COOKIE, token, max_age=int(ADMIN_LIFETIME.total_seconds()),
        path="/", secure=True, httponly=True, samesite="strict",
    )
    return response


@endpoint(write=True)
async def end_session(request: Request) -> JSONResponse:
    # Not require_admin: someone dropped from the admin list may still end their own session.
    session = cookie_session(request, ADMIN_COOKIE, "admin")
    with db(request).tx() as c:
        sessions.revoke_in(db(request), session.id)
        log(c, session, "session_end")
    response = JSONResponse({})
    response.delete_cookie(ADMIN_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


def find(c: sqlite3.Connection, table: str, id: str) -> None:
    if not c.execute(f"SELECT 1 FROM {table} WHERE id = ?", (id,)).fetchone():
        raise BoardError("not_found", f"no such {table[:-1]} {id!r}")


@endpoint(write=True)
async def revoke(request: Request) -> JSONResponse:
    who, target = admin(request), request.path_params["id"]
    with db(request).tx() as c:
        find(c, "sessions", target)
        ended = sessions.revoke_in(db(request), target)
        log(c, who, "revoke", target, {"revoked": ended})
    return JSONResponse({"session": list_sessions(request, id=target)[0]})


@endpoint(write=True)
async def disable(request: Request) -> JSONResponse:
    who, target = admin(request), request.path_params["id"]
    with db(request).tx() as c:
        find(c, "accounts", target)
        c.execute("UPDATE accounts SET disabled = 1 WHERE id = ?", (target,))
        ended = [r[0] for r in c.execute(
            "SELECT id FROM sessions WHERE account_id = ? AND revoked_at IS NULL", (target,)).fetchall()]
        for session_id in ended:
            sessions.revoke_in(db(request), session_id)
        log(c, who, "disable", target, {"revoked": ended})
    return JSONResponse({"account_id": target, "disabled": True, "revoked": ended})


@endpoint(write=True)
async def enable(request: Request) -> JSONResponse:
    who, target = admin(request), request.path_params["id"]
    with db(request).tx() as c:
        find(c, "accounts", target)
        c.execute("UPDATE accounts SET disabled = 0 WHERE id = ?", (target,))
        log(c, who, "enable", target)
    return JSONResponse({"account_id": target, "disabled": False})


def list_sessions(request: Request, **where: str) -> list[dict]:
    """where maps sessions columns (never caller-chosen names) to values."""
    sql = SESSIONS_SQL + "".join(f" AND s.{column} = ?" for column in where) + " ORDER BY s.created_at"
    return [dict(r) for r in db(request).conn.execute(sql, list(where.values()))]


@endpoint(write=False)
async def get_sessions(request: Request) -> JSONResponse:
    admin(request)
    q = request.query_params
    where = {}
    if "account" in q:
        where["account_id"] = q["account"]
    if "kind" in q:
        if q["kind"] not in ("key", "web", "admin"):
            raise BoardError("bad_request", "kind must be key, web or admin")
        where["kind"] = q["kind"]
    rows = list_sessions(request, **where)
    if "active" in q:
        if q["active"] not in ("true", "false"):
            raise BoardError("bad_request", "active must be true or false")
        at = ts(now())
        want = q["active"] == "true"
        rows = [r for r in rows if (r["revoked_at"] is None and r["expires_at"] > at) == want]
    return JSONResponse({"sessions": rows})


routes = [
    Route("/admin/session", start_session, methods=["POST"]),
    Route("/admin/session/end", end_session, methods=["POST"]),
    Route("/admin/api/sessions", get_sessions, methods=["GET"]),
    Route("/admin/api/sessions/{id}/revoke", revoke, methods=["POST"]),
    Route("/admin/api/accounts/{id}/disable", disable, methods=["POST"]),
    Route("/admin/api/accounts/{id}/enable", enable, methods=["POST"]),
]
