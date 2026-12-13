import asyncio
from datetime import timedelta

import pytest
from test_acceptance import Direct, expect_unauthorized, until_waiting

from board import sessions
from board.core import Board
from board.errors import BoardError

EVIL = "https://evil.test"


@pytest.mark.anyio
async def test_only_an_admin_web_session_gets_an_admin_cookie(env):
    _, bob_web = env.session("per_bob")
    env.error(await env.call("POST", "/admin/session", cookie=(sessions.WEB_COOKIE, bob_web)), 403, "forbidden")
    _, ada_key = env.session("per_admin", kind="key")
    env.error(await env.call("POST", "/admin/session", cookie=(sessions.WEB_COOKIE, ada_key)), 401, "unauthorized")
    env.error(await env.call("POST", "/admin/session"), 401, "unauthorized")
    _, ada_web = env.session("per_admin")
    for origin in (EVIL, None):
        response = await env.call("POST", "/admin/session", cookie=(sessions.WEB_COOKIE, ada_web), origin=origin)
        env.error(response, 403, "forbidden")

    response = await env.call("POST", "/admin/session", cookie=(sessions.WEB_COOKIE, ada_web))
    assert response.status_code == 200
    set_cookie = response.headers["set-cookie"]
    assert set_cookie.startswith(sessions.ADMIN_COOKIE + "=")
    for attr in ("HttpOnly", "Secure", "SameSite=strict", "Path=/", "Max-Age=3600"):
        assert attr in set_cookie
    admin = sessions.authenticate(env.db, response.cookies[sessions.ADMIN_COOKIE])
    assert (admin.kind, admin.account_id) == ("admin", "per_admin")
    assert admin.expires_at - admin.created_at <= timedelta(hours=1)


@pytest.mark.anyio
async def test_api_accepts_only_a_live_admin_cookie(env):
    _, web = env.session("per_admin")
    _, key = env.session("per_admin", kind="key")
    _, bob_admin = env.session("per_bob", kind="admin")
    for headers, cookie in [
        ({}, None),
        ({"Authorization": f"Bearer {key}"}, None),
        ({}, (sessions.WEB_COOKIE, web)),
        ({}, (sessions.ADMIN_COOKIE, web)),
        ({}, (sessions.ADMIN_COOKIE, key)),
    ]:
        env.error(await env.call("GET", "/admin/api/sessions", cookie=cookie, headers=headers), 401, "unauthorized")
    env.error(await env.admin("GET", "/admin/api/sessions", bob_admin), 403, "forbidden")

    token = await env.admin_token()
    response = await env.admin("GET", "/admin/api/sessions", token, origin=EVIL)
    assert response.status_code == 200
    assert not [h for h in response.headers if h.startswith("access-control-")]


@pytest.mark.anyio
async def test_cross_origin_write_is_refused(env):
    token = await env.admin_token()
    target, _ = env.session("per_bob", kind="key")
    for origin in (EVIL, "https://board.test.evil.test", None):
        env.error(await env.admin("POST", f"/admin/api/sessions/{target.id}/revoke", token, origin=origin), 403, "forbidden")
        env.error(await env.admin("POST", "/admin/api/accounts/per_bob/disable", token, origin=origin), 403, "forbidden")
    assert env.revoked(target.id) is None
    assert env.log() == [("per_admin", sessions.authenticate(env.db, token).id, "session_start", None)]


@pytest.mark.anyio
async def test_revoke_ends_a_key_at_once(env):
    token = await env.admin_token()
    admin_id = sessions.authenticate(env.db, token).id
    target, key = env.session("per_bob", kind="key")

    async def mcp_status():
        response = await env.call("POST", "/mcp", headers={"Authorization": f"Bearer {key}"}, json={}, origin=None)
        return response.status_code

    assert await mcp_status() != 401
    response = await env.admin("POST", f"/admin/api/sessions/{target.id}/revoke", token)
    assert response.status_code == 200, response.text
    assert await mcp_status() == 401
    assert env.log()[-1] == ("per_admin", admin_id, "revoke", target.id)
    env.error(await env.admin("POST", "/admin/api/sessions/ses_missing/revoke", token), 404, "not_found")


@pytest.mark.anyio
async def test_disable_ends_every_session_and_enable_clears_the_flag(env):
    token = await env.admin_token()
    admin_id = sessions.authenticate(env.db, token).id
    bobs = [env.session("per_bob", kind=k) for k in ("key", "web", "admin")]
    other, other_key = env.session("per_admin", kind="key")

    response = await env.admin("POST", "/admin/api/accounts/per_bob/disable", token)
    assert response.status_code == 200, response.text
    assert env.db.conn.execute("SELECT disabled FROM accounts WHERE id = 'per_bob'").fetchone()[0] == 1
    for session, bob_token in bobs:
        assert env.revoked(session.id) is not None
        with pytest.raises(BoardError):
            sessions.authenticate(env.db, bob_token)
    assert env.revoked(other.id) is None

    response = await env.admin("POST", "/admin/api/accounts/per_bob/enable", token)
    assert response.status_code == 200, response.text
    assert env.db.conn.execute("SELECT disabled FROM accounts WHERE id = 'per_bob'").fetchone()[0] == 0
    with pytest.raises(BoardError):
        sessions.authenticate(env.db, bobs[0][1])
    assert env.log()[-2:] == [
        ("per_admin", admin_id, "disable", "per_bob"),
        ("per_admin", admin_id, "enable", "per_bob"),
    ]
    for action in ("disable", "enable"):
        env.error(await env.admin("POST", f"/admin/api/accounts/per_nobody/{action}", token), 404, "not_found")


@pytest.mark.anyio
async def test_disable_wakes_a_waiting_updates_call(env):
    token = await env.admin_token()
    bob, _ = env.session("per_bob", kind="key")
    waiting = asyncio.create_task(Direct(Board(env.db), bob).call("updates", wait=10))
    await until_waiting(env.db)
    response = await env.admin("POST", "/admin/api/accounts/per_bob/disable", token)
    assert response.status_code == 200
    await expect_unauthorized(waiting)


@pytest.mark.anyio
async def test_list_sessions_filters_and_never_shows_tokens(env):
    token = await env.admin_token()
    key, key_token = env.session("per_bob", kind="key")
    gone, _ = env.session("per_bob", kind="key", label="gone")
    sessions.revoke(env.db, gone.id)

    async def ids(query):
        response = await env.admin("GET", f"/admin/api/sessions{query}", token)
        assert response.status_code == 200, response.text
        assert key_token not in response.text and "token_hash" not in response.text
        return {s["id"] for s in response.json()["sessions"]}

    assert await ids("?account=per_bob") == {key.id, gone.id}
    assert await ids("?account=per_bob&active=true") == {key.id}
    assert await ids("?account=per_bob&active=false") == {gone.id}
    assert len(await ids("?kind=admin")) == 1
    child, _ = sessions.mint_worker(env.db, key, "w1")
    listed = (await env.admin("GET", "/admin/api/sessions?account=per_bob&active=true", token)).json()["sessions"]
    assert {(s["id"], s["parent_id"]) for s in listed} == {(key.id, None), (child.id, key.id)}
    for bad in ("?kind=root", "?active=maybe"):
        env.error(await env.admin("GET", f"/admin/api/sessions{bad}", token), 400, "bad_request")


@pytest.mark.anyio
async def test_ending_the_admin_session(env):
    token = await env.admin_token()
    admin_id = sessions.authenticate(env.db, token).id
    env.error(await env.admin("POST", "/admin/session/end", token, origin=EVIL), 403, "forbidden")
    response = await env.admin("POST", "/admin/session/end", token)
    assert response.status_code == 200
    assert 'Max-Age=0' in response.headers["set-cookie"]
    assert env.revoked(admin_id) is not None
    assert env.log()[-1] == ("per_admin", admin_id, "session_end", None)
    env.error(await env.admin("GET", "/admin/api/sessions", token), 401, "unauthorized")


@pytest.mark.anyio
async def test_disable_releases_the_accounts_claims(env):
    token = await env.admin_token()
    board = Board(env.db)
    bob, _ = env.session("per_bob", kind="key")
    author, _ = env.session("per_admin", kind="key")
    root = board.post(author, title="t")
    board.claim(bob, root.id)
    response = await env.admin("POST", "/admin/api/accounts/per_bob/disable", token)
    assert response.status_code == 200
    row = env.db.conn.execute("SELECT status, claim_session_id FROM posts WHERE id = ?", (root.id,)).fetchone()
    assert tuple(row) == ("open", None)
    (kind,) = env.db.conn.execute("SELECT kind FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    assert kind == "released"
