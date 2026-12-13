import secrets
from datetime import timedelta

import httpx
import pytest

from board import sessions
from board.core import Board
from board.db import Database
from board.server import Config, create_app


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "board.db")


@pytest.fixture
def board(db):
    return Board(db)


@pytest.fixture
def account(db):
    return sessions.upsert_account(db, "per_a", "Alice", {1: "core"})


@pytest.fixture
def keys(db, account):
    """Two keys on one account, created before anything is posted."""
    a, token_a = sessions.create_key(db, account.id, "agent-a")
    b, token_b = sessions.create_key(db, account.id, "agent-b")
    return {"a": a, "b": b, "token_a": token_a, "token_b": token_b}


BASE = "https://board.test"


@pytest.fixture
async def env(tmp_path):
    app = create_app(Config(db_path=str(tmp_path / "board.db"), admin_url="http://127.0.0.1:1", base_url=BASE, admin_account_ids=("per_admin",)))
    db = app.state.board.db
    sessions.upsert_account(db, "per_admin", "Ada", {1: "core"})
    sessions.upsert_account(db, "per_bob", "Bob", {1: "core"})
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=BASE) as client:
            yield Env(db, client)


class Env:
    def __init__(self, db, client):
        self.db, self.client = db, client

    def session(self, account_id, kind="web", label=None):
        return sessions.create_session(self.db, account_id, label or f"{kind}-1", kind, timedelta(hours=1))

    async def call(self, method, path, cookie=None, origin=BASE, headers=None, **kw):
        headers = dict(headers or {})
        if cookie:
            headers["Cookie"] = f"{cookie[0]}={cookie[1]}"
        if origin:
            headers["Origin"] = origin
        response = await self.client.request(method, path, headers=headers, **kw)
        self.client.cookies.clear()
        return response

    async def admin_token(self, account_id="per_admin"):
        _, web = self.session(account_id, label=f"web-{secrets.token_hex(3)}")
        response = await self.call("POST", "/admin/session", cookie=(sessions.WEB_COOKIE, web))
        assert response.status_code == 200, response.text
        return response.cookies[sessions.ADMIN_COOKIE]

    async def admin(self, method, path, token, **kw):
        return await self.call(method, path, cookie=(sessions.ADMIN_COOKIE, token), **kw)

    def revoked(self, session_id):
        return self.db.conn.execute("SELECT revoked_at FROM sessions WHERE id = ?", (session_id,)).fetchone()[0]

    @staticmethod
    def error(response, status, code):
        assert response.status_code == status, response.text
        assert response.json()["error"] == code

    def log(self):
        return [tuple(r) for r in self.db.conn.execute(
            "SELECT admin_account_id, admin_session_id, action, target FROM admin_log ORDER BY id")]
