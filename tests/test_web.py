"""Browser login through tests/stub_admin.py (never the real admin), and agent-key management."""

import json
import os
import re
import subprocess
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastmcp import Client

from board import sessions, web
from board.server import Config, create_app
from test_acceptance import free_port, serve

STUB = Path(__file__).parent / "stub_admin.py"


@contextmanager
def stub_admin(tmp: Path, port: int | None = None, **env: str):
    tmp.mkdir(exist_ok=True)
    calls = tmp / "calls"
    calls.touch()
    port = port or free_port()
    url = f"http://localhost:{port}"
    env = {**os.environ, **env, "STUB_CALLS_FILE": str(calls), "FASTMCP_HOME": str(tmp / "fastmcp")}
    proc = subprocess.Popen([sys.executable, str(STUB), str(port)], env=env)
    try:
        for _ in range(100):
            try:
                httpx.get(f"{url}/.well-known/oauth-authorization-server", timeout=1)
                break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("stub admin did not start")
        yield {"url": url, "calls": calls}
    finally:
        proc.terminate()
        proc.wait()


@pytest.fixture(scope="module")
def admin(tmp_path_factory):
    with stub_admin(tmp_path_factory.mktemp("stub")) as admin:
        yield admin


@pytest.fixture
def config(tmp_path, admin):
    return Config(
        db_path=str(tmp_path / "board.db"),
        admin_url=admin["url"],
        state_path=str(tmp_path / "state" / "admin-client.json"),
    )


@asynccontextmanager
async def running(config, port: int | None = None):
    port = port or free_port()
    app = create_app(replace(config, base_url=f"http://127.0.0.1:{port}"))
    async with serve(app, port) as mcp_url:
        base = mcp_url.removesuffix("/mcp")
        async with httpx.AsyncClient(base_url=base, timeout=10) as http:
            yield app, http


def set_cookies(response: httpx.Response) -> dict[str, str]:
    """httpx will not send Secure cookies over http, so the tests carry cookies by hand."""
    return {c.split("=", 1)[0]: c.split("=", 1)[1].split(";")[0] for c in response.headers.get_list("set-cookie")}


async def start_login(http) -> tuple[str, dict[str, str]]:
    """Follows /login through the stub's auto-approving /authorize; returns the callback URL and cookies."""
    to_admin = await http.get("/login")
    assert to_admin.status_code in (302, 303, 307)
    callback = httpx.get(to_admin.headers["location"]).headers["location"]
    return callback, as_header(set_cookies(to_admin))


async def log_in(http) -> httpx.Response:
    callback, cookies = await start_login(http)
    return await http.get(callback, headers=cookies)


def as_header(cookies: dict[str, str]) -> dict[str, str]:
    return {"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())} if cookies else {}


def web_cookie(response) -> dict[str, str]:
    return as_header({sessions.WEB_COOKIE: set_cookies(response)[sessions.WEB_COOKIE]})


@pytest.mark.anyio
async def test_login(config, admin):
    async with running(config) as (app, http):
        to_admin = await http.get("/login")
        query = parse_qs(urlparse(to_admin.headers["location"]).query)
        assert query["resource"] == [f"{admin['url']}/mcp"]
        assert query["code_challenge_method"] == ["S256"]
        assert query["redirect_uri"] == [f"{http.base_url}/auth/callback"]

        calls_before = admin["calls"].read_text().split()
        done = await log_in(http)
        assert done.status_code in (302, 303)
        assert admin["calls"].read_text().split()[len(calls_before):] == ["my_profile", "my_teams"]
        header = next(c for c in done.headers.get_list("set-cookie") if c.startswith(sessions.WEB_COOKIE))
        assert {"HttpOnly", "Secure", "SameSite=lax", "Path=/"} <= {p.strip() for p in header.split(";")}

        db = app.state.board.db
        account = db.conn.execute("SELECT * FROM accounts").fetchone()
        assert (account["id"], account["name"], json.loads(account["teams"])) == (
            "per_stub123", "Stub Person", [{"id": 1, "name": "core"}, {"id": 2, "name": "agents"}]
        )
        session = sessions.authenticate(db, set_cookies(done)[sessions.WEB_COOKIE])
        assert session.kind == "web" and re.fullmatch(r"web-[0-9a-f]{8}", session.label)
        dump = "\n".join(db.conn.iterdump())
        assert "test_access_token_" not in dump and "test_refresh_token_" not in dump

        home = await http.get("/", headers=web_cookie(done))
        assert "Stub Person" in home.text
        assert "default-src 'none'" in home.headers["content-security-policy"]

        second = await log_in(http)
        assert sessions.authenticate(db, set_cookies(second)[sessions.WEB_COOKIE]).label not in ("web-2", session.label)

        logout = await http.post("/logout", headers={**web_cookie(done), "Origin": str(http.base_url)})
        assert logout.status_code in (302, 303)
        assert (await http.get("/", headers=web_cookie(done))).text.count("/login") >= 1
        with pytest.raises(Exception):
            sessions.authenticate(db, set_cookies(done)[sessions.WEB_COOKIE])


@pytest.mark.anyio
@pytest.mark.parametrize(
    "stub_env, allowed",
    [
        ({"STUB_LIFECYCLE": "active"}, True),
        ({"STUB_LIFECYCLE": "onboarding"}, True),
        ({"STUB_LIFECYCLE": "inactive"}, False),
        ({"STUB_LIFECYCLE": "offboarded"}, False),
        ({"STUB_LIFECYCLE": ""}, False),
        ({"STUB_NO_PROFILE": "1"}, False),
        ({"STUB_UNKNOWN_PERSON": "1"}, False),
    ],
)
async def test_login_gate(config, tmp_path, stub_env, allowed):
    with stub_admin(tmp_path / "stub", **stub_env) as admin:
        async with running(replace(config, admin_url=admin["url"])) as (app, http):
            done = await log_in(http)
            assert (sessions.WEB_COOKIE in set_cookies(done)) == allowed
            db = app.state.board.db
            if allowed:
                assert db.conn.execute("SELECT lifecycle FROM accounts").fetchone()[0] == stub_env["STUB_LIFECYCLE"]
            else:
                assert done.status_code == 403
                assert db.conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0


@pytest.mark.anyio
async def test_state_mismatch_rejected(config):
    async with running(config) as (app, http):
        callback, cookies = await start_login(http)
        _, other_cookies = await start_login(http)
        for jar in (other_cookies, {}):
            done = await http.get(callback, headers=jar)
            assert done.status_code == 400
            assert sessions.WEB_COOKIE not in set_cookies(done)
        tampered = callback.replace("state=", "state=x")
        assert (await http.get(tampered, headers=cookies)).status_code == 400
        assert (await http.get("/auth/callback?state=%C3%A9", headers=cookies)).status_code == 400


@pytest.mark.anyio
async def test_disabled_account_refused(config):
    async with running(config) as (app, http):
        db = app.state.board.db
        sessions.upsert_account(db, "per_stub123", "Stub Person", {})
        with db.tx() as c:
            c.execute("UPDATE accounts SET disabled = 1 WHERE id = 'per_stub123'")
        done = await log_in(http)
        assert done.status_code == 403
        assert sessions.WEB_COOKIE not in set_cookies(done)


@pytest.mark.anyio
async def test_registers_once_and_again_when_admin_forgets(config):
    state, port = Path(config.state_path), free_port()
    async with running(config, port) as (app, http):
        assert not state.exists()
        await log_in(http)
        first = json.loads(state.read_text())["client_id"]
        assert state.stat().st_mode & 0o777 == 0o600
    async with running(config, port) as (app, http):
        assert sessions.WEB_COOKIE in set_cookies(await log_in(http))
        assert json.loads(state.read_text())["client_id"] == first
    state.write_text(json.dumps({**json.loads(state.read_text()), "client_id": "forgotten"}))
    async with running(config, port) as (app, http):
        assert sessions.WEB_COOKIE in set_cookies(await log_in(http))
        assert json.loads(state.read_text())["client_id"] not in ("forgotten", first)


@pytest.mark.anyio
async def test_a_refused_registration_says_why(config, tmp_path, caplog):
    with stub_admin(tmp_path / "refusing", STUB_REFUSE_REGISTRATION="1") as refusing:
        async with running(replace(config, admin_url=refusing["url"])) as (app, http):
            response = await http.get("/login")
    assert response.status_code == 502
    for page_or_log in (response.text, caplog.text):
        assert "refused" in page_or_log
        assert "invalid_redirect_uri" in page_or_log
        assert "redirect_uri is not in the allowlist" in page_or_log


@pytest.mark.anyio
async def test_registration_check_is_cached(config, monkeypatch):
    probes = []
    is_registered = web.Admin.is_registered

    async def counted(self, http, client_id):
        probes.append(client_id)
        return await is_registered(self, http, client_id)

    monkeypatch.setattr(web.Admin, "is_registered", counted)
    port = free_port()
    async with running(config, port) as (app, http):
        await log_in(http)
    async with running(config, port) as (app, http):
        for _ in range(3):
            assert sessions.WEB_COOKIE in set_cookies(await log_in(http))
        assert len(probes) == 1
        # Anyone can forge this redirect, so it only makes the next login ask admin again.
        client_id = json.loads(Path(config.state_path).read_text())["client_id"]
        callback, cookies = await start_login(http)
        state = parse_qs(urlparse(callback).query)["state"][0]
        forged = await http.get("/auth/callback", params={"state": state, "error": "invalid_client"}, headers=cookies)
        assert forged.status_code == 400
        assert sessions.WEB_COOKIE in set_cookies(await log_in(http))
        assert len(probes) == 2
        assert json.loads(Path(config.state_path).read_text())["client_id"] == client_id


@pytest.mark.anyio
async def test_logins_in_flight_are_capped(config, monkeypatch):
    monkeypatch.setattr(web, "MAX_PENDING", 2)
    async with running(config) as (app, http):
        oldest, jar = await start_login(http)
        for _ in range(2):
            await start_login(http)
        assert (await http.get(oldest, headers=jar)).status_code == 400
        assert sessions.WEB_COOKIE in set_cookies(await log_in(http))


@pytest.mark.anyio
async def test_registers_again_when_admin_forgets_while_running(config, tmp_path, monkeypatch):
    # admin forgetting a client is only seen by the probe, which is cached.
    monkeypatch.setattr(web, "REGISTERED_TTL", 0)
    state, admin_port = Path(config.state_path), free_port()
    config = replace(config, admin_url=f"http://localhost:{admin_port}")
    async with running(config) as (app, http):
        with stub_admin(tmp_path / "first", admin_port):
            await log_in(http)
        first = json.loads(state.read_text())["client_id"]
        with stub_admin(tmp_path / "second", admin_port):
            assert sessions.WEB_COOKIE in set_cookies(await log_in(http))
        assert json.loads(state.read_text())["client_id"] != first


@pytest.mark.anyio
async def test_configured_client_id_skips_registration(config):
    port = free_port()
    async with running(config, port) as (app, http):
        await log_in(http)
    client_id = json.loads(Path(config.state_path).read_text())["client_id"]
    Path(config.state_path).unlink()
    async with running(replace(config, client_id=client_id), port) as (app, http):
        assert sessions.WEB_COOKIE in set_cookies(await log_in(http))
    assert not Path(config.state_path).exists()


@pytest.mark.anyio
async def test_keys(config):
    async with running(config) as (app, http):
        cookie = web_cookie(await log_in(http))
        origin = {"Origin": str(http.base_url)}

        created = await http.post("/api/keys", json={"label": "agent-x", "days": 3}, headers={**cookie, **origin})
        assert created.status_code == 201
        key = created.json()
        assert key["token"].startswith("bk_") and key["label"] == "agent-x"

        bearer = {"Authorization": f"Bearer {key['token']}"}
        minted = await http.post("/api/workers", json={"name": "w1"}, headers=bearer)
        assert minted.status_code == 200, minted.text
        worker = minted.json()
        listed = (await http.get("/api/keys", headers=cookie)).json()["keys"]
        assert [(k["id"], k["label"], k["parent_id"]) for k in listed] == [
            (key["id"], "agent-x", None), (worker["session_id"], "w1", key["id"])
        ]
        assert "token" not in listed[0]

        async with Client(f"{http.base_url}/mcp", auth=key["token"]) as agent:
            assert (await agent.call_tool("watch", {})).structured_content is not None

        assert (await http.get("/api/keys", headers=bearer)).status_code == 401
        assert (await http.get("/api/keys", headers={**cookie, **bearer})).status_code == 401
        assert (await http.post("/api/keys", json={"label": "k2"}, headers={**bearer, **origin})).status_code == 401
        assert (await http.get("/api/keys", headers={"Cookie": f"{sessions.WEB_COOKIE}={key['token']}"})).status_code == 401

        for bad in ({}, {"Origin": "https://evil.example"}):
            assert (await http.post("/api/keys", json={"label": "k3"}, headers={**cookie, **bad})).status_code == 403
            revoke = await http.post(f"/api/keys/{key['id']}/revoke", headers={**cookie, **bad})
            assert revoke.status_code == 403
        for bad_body in ({"label": "Bad Label"}, {"label": "big", "days": 10**12}, {"label": "web-9"}):
            assert (await http.post("/api/keys", json=bad_body, headers={**cookie, **origin})).status_code == 400
        huge = json.dumps({"label": "big", "pad": "x" * (2 * 1024 * 1024)})
        assert (await http.post("/api/keys", content=huge, headers={**cookie, **origin})).status_code == 400

        db = app.state.board.db
        other = sessions.upsert_account(db, "per_other", "Other", {2: "agents"})
        foreign, _ = sessions.create_key(db, other.id, "theirs")
        assert (await http.post(f"/api/keys/{foreign.id}/revoke", headers={**cookie, **origin})).status_code == 404
        sessions.live_session(db, foreign.id)

        assert (await http.post(f"/api/keys/{key['id']}/revoke", headers={**cookie, **origin})).status_code == 200
        assert (await http.get("/api/keys", headers=cookie)).json()["keys"] == []
        response = await http.post(f"{http.base_url}/mcp", headers={"Authorization": f"Bearer {key['token']}"}, json={})
        assert response.status_code == 401


@pytest.mark.parametrize("env, starts", [
    ({}, False),
    ({"BOARD_ADMIN_URL": ""}, False),
    ({"BOARD_ADMIN_URL": "https://admin.example"}, True),
])
def test_the_admin_url_must_be_named(monkeypatch, env, starts):
    """A default would let a deploy that forgot BOARD_ADMIN_URL quietly take its logins from the wrong admin."""
    monkeypatch.delenv("BOARD_ADMIN_URL", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    if starts:
        assert Config.from_env().admin_url == env["BOARD_ADMIN_URL"]
    else:
        with pytest.raises(SystemExit, match="BOARD_ADMIN_URL"):
            Config.from_env()


@pytest.mark.anyio
async def test_whoami_warns_only_about_unparseable_teams(monkeypatch, caplog):
    class FakeClient:
        def __init__(self, *a, **k): ...
        async def __aenter__(self): return self
        async def __aexit__(self, *a): ...
        async def call_tool(self, name, args):
            return {"teams": [{"id": 1, "name": "a"}, {"id": 1, "name": "a"}, 2, {"name": "x"}]} if name == "my_teams" else {}

    monkeypatch.setattr(web, "Client", FakeClient)
    monkeypatch.setattr(web, "tool_data", lambda r: r)
    _, named = await web.whoami("http://x", "t")
    assert named == {1: "a", 2: None}
    assert "ignored 1 of admin's teams" in caplog.text
