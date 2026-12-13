"""Worker child sessions: one agent key mints a session per named worker."""

import json
from datetime import timedelta

import pytest
from fastmcp import Client
from test_api import running

from board import sessions
from board.core import Board
from board.db import parse_ts, ts


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


async def mint(env, token, name="w1"):
    return await env.call("POST", "/api/workers", headers=bearer(token), origin=None, json={"name": name})


async def self_revoke(env, token):
    return await env.call("POST", "/api/workers/self/revoke", headers=bearer(token), origin=None)


async def mcp_status(env, token):
    return (await env.call("POST", "/mcp", headers=bearer(token), json={}, origin=None)).status_code


@pytest.mark.anyio
async def test_mint_rotates_and_keeps_the_session(env):
    parent, key = sessions.create_key(env.db, "per_bob", "laptop")
    first = await mint(env, key)
    assert first.status_code == 200, first.text
    body = first.json()
    assert set(body) == {"token", "session_id", "label", "expires_at"}
    assert body["token"].startswith("bk_") and body["label"] == "w1"
    child = sessions.authenticate(env.db, body["token"])
    assert (child.id, child.account_id, child.kind, child.parent_id) == (body["session_id"], "per_bob", "key", parent.id)
    assert ts(child.expires_at) == body["expires_at"]
    assert timedelta(hours=23, minutes=59) < child.expires_at - child.created_at <= timedelta(hours=24)
    assert await mcp_status(env, body["token"]) != 401

    board = Board(env.db)
    root = board.post(parent, title="t")
    board.claim(child, root.id)
    cursor = env.db.conn.execute("SELECT seq FROM cursors WHERE session_id = ?", (child.id,)).fetchone()[0]

    env.db.conn.execute("UPDATE sessions SET expires_at = ? WHERE id = ?", (ts(child.created_at + timedelta(hours=1)), child.id))
    again = await mint(env, key)
    assert again.status_code == 200, again.text
    assert again.json()["session_id"] == child.id and again.json()["token"] != body["token"]
    assert parse_ts(again.json()["expires_at"]) - child.created_at > timedelta(hours=23)
    assert await mcp_status(env, body["token"]) == 401
    assert await mcp_status(env, again.json()["token"]) != 401
    assert env.db.conn.execute("SELECT claim_session_id FROM posts WHERE id = ?", (root.id,)).fetchone()[0] == child.id
    assert env.db.conn.execute("SELECT seq FROM cursors WHERE session_id = ?", (child.id,)).fetchone()[0] == cursor


@pytest.mark.anyio
async def test_who_may_mint(env):
    _, key = env.session("per_bob", kind="key", label="laptop")
    child = (await mint(env, key)).json()["token"]
    env.error(await mint(env, child, "w2"), 403, "forbidden")
    for kind in ("web", "admin"):
        _, token = env.session("per_bob", kind=kind)
        env.error(await mint(env, token), 403, "forbidden")
    _, web = env.session("per_bob", label="web-2")
    no_bearer = await env.call("POST", "/api/workers", cookie=(sessions.WEB_COOKIE, web), json={"name": "w3"})
    env.error(no_bearer, 401, "unauthorized")
    for token in ("bk_nonsense", ""):
        env.error(await mint(env, token), 401, "unauthorized")

    for name in ("", "Upper", "a" * 41, "web-x", 7, None):
        env.error(await mint(env, key, name), 400, "bad_request")
    env.session("per_bob", kind="key", label="taken")
    env.error(await mint(env, key, "taken"), 409, "conflict")


async def self_check(env, token):
    return await env.call("GET", "/api/workers/self", headers=bearer(token), origin=None)


@pytest.mark.anyio
async def test_self_check_tells_a_rotation_from_a_lost_session(env):
    parent, key = env.session("per_bob", kind="key", label="laptop")
    old = (await mint(env, key)).json()
    new = (await mint(env, key)).json()
    response = await self_check(env, new["token"])
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"name": "w1", "session_id": new["session_id"], "expires_at": new["expires_at"]}
    env.error(await self_check(env, old["token"]), 401, "replaced")
    assert "another process minted this worker name" in (await self_check(env, old["token"])).json()["message"]
    newest = (await mint(env, key)).json()
    env.error(await self_check(env, new["token"]), 401, "replaced")
    env.error(await self_check(env, old["token"]), 401, "unauthorized")

    env.error(await self_check(env, key), 403, "forbidden")
    _, web = env.session("per_bob")
    env.error(await self_check(env, web), 403, "forbidden")
    for token in ("bk_nonsense", ""):
        env.error(await self_check(env, token), 401, "unauthorized")

    other = (await mint(env, key, "w2")).json()
    sessions.revoke(env.db, other["session_id"])
    env.error(await self_check(env, other["token"]), 401, "unauthorized")

    sessions.revoke(env.db, parent.id)
    for token in (newest["token"], new["token"]):
        env.error(await self_check(env, token), 401, "unauthorized")


@pytest.mark.anyio
async def test_live_children_are_capped(env, monkeypatch):
    monkeypatch.setattr(sessions, "MAX_WORKERS", 2)
    _, key = env.session("per_bob", kind="key", label="laptop")
    assert [(await mint(env, key, n)).status_code for n in ("w1", "w2")] == [200, 200]
    env.error(await mint(env, key, "w3"), 409, "conflict")
    assert (await mint(env, key, "w1")).status_code == 200
    sessions.revoke(env.db, sessions.authenticate(env.db, (await mint(env, key, "w2")).json()["token"]).id)
    assert (await mint(env, key, "w3")).status_code == 200


@pytest.mark.anyio
async def test_a_child_never_outlives_its_parent(env):
    parent, key = env.session("per_bob", kind="key", label="laptop")
    child = (await mint(env, key)).json()
    assert parse_ts(child["expires_at"]) == parent.expires_at


@pytest.mark.anyio
async def test_self_revoke_releases_claims(env):
    parent, key = env.session("per_bob", kind="key", label="laptop")
    token = (await mint(env, key)).json()["token"]
    child = sessions.authenticate(env.db, token)
    board = Board(env.db)
    root = board.post(parent, title="t")
    board.claim(child, root.id)

    env.error(await self_revoke(env, key), 403, "forbidden")
    _, web = env.session("per_bob")
    env.error(await self_revoke(env, web), 403, "forbidden")
    response = await self_revoke(env, token)
    assert (response.status_code, response.json()) == (200, {})
    assert tuple(env.db.conn.execute("SELECT status, claim_session_id FROM posts WHERE id = ?", (root.id,)).fetchone()) == ("open", None)
    env.error(await self_revoke(env, token), 401, "unauthorized")
    assert await mcp_status(env, key) != 401


@pytest.mark.anyio
@pytest.mark.parametrize("how", ["keys", "admin", "disable"])
async def test_ending_the_parent_ends_its_children(env, how):
    parent, key = env.session("per_bob", kind="key", label="laptop")
    token = (await mint(env, key)).json()["token"]
    child = sessions.authenticate(env.db, token)
    board = Board(env.db)
    root = board.post(parent, title="t")
    board.claim(child, root.id)
    if how == "keys":
        _, web = env.session("per_bob")
        response = await env.call("POST", f"/api/keys/{parent.id}/revoke", cookie=(sessions.WEB_COOKIE, web))
    else:
        admin = await env.admin_token()
        path = f"/admin/api/sessions/{parent.id}/revoke" if how == "admin" else "/admin/api/accounts/per_bob/disable"
        response = await env.admin("POST", path, admin)
    assert response.status_code == 200, response.text
    assert env.revoked(child.id) is not None
    assert await mcp_status(env, token) == 401
    assert env.db.conn.execute("SELECT claim_session_id FROM posts WHERE id = ?", (root.id,)).fetchone()[0] is None
    if how != "keys":
        (detail,) = env.db.conn.execute("SELECT detail FROM admin_log ORDER BY id DESC LIMIT 1").fetchone()
        assert child.id in json.loads(detail)["revoked"]


@pytest.mark.anyio
async def test_a_child_works_over_mcp(tmp_path):
    async with running(tmp_path) as (app, http):
        db = app.state.board.db
        account = sessions.upsert_account(db, "per_a", "Alice", {1: "core"})
        _, key = sessions.create_key(db, account.id, "laptop")
        child = (await http.post("/api/workers", json={"name": "w1"}, headers=bearer(key))).json()
        async with Client(f"{http.base_url}/mcp", auth=child["token"]) as agent:
            post = (await agent.call_tool("post", {"title": "from a worker"})).structured_content
        assert post["author_label"] == "w1"
        (author,) = db.conn.execute("SELECT author_session_id FROM posts WHERE id = ?", (post["id"],)).fetchone()
        assert author == child["session_id"]
