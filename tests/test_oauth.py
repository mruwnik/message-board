"""The board as the OAuth server for MCP clients; people log in through tests/stub_admin.py."""

import re
import secrets
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.auth import OAuth
from mcp.shared.auth import AuthorizationCodeResult

from board import sessions
from board.web import challenge
from test_web import admin, as_header, config, running, set_cookies, stub_admin, web_cookie  # noqa: F401

REDIRECT = "http://localhost:9999/callback"


async def register(http, name="Claude Code", redirect=REDIRECT) -> httpx.Response:
    return await http.post("/register", json={
        "client_name": name, "redirect_uris": [redirect], "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code"], "response_types": ["code"],
    })


def authorize_params(client: dict, verifier: str, redirect: str = REDIRECT) -> dict:
    return {
        "response_type": "code", "client_id": client["client_id"], "redirect_uri": redirect,
        "code_challenge": challenge(verifier), "code_challenge_method": "S256", "state": "st8",
    }


async def to_consent(http, url: str, cookie: dict) -> tuple[httpx.Response, dict]:
    """GETs a consent URL, logging in through the stub first if there is no web session."""
    page = await http.get(url, headers=cookie)
    if page.status_code == 200 or cookie:
        return page, cookie
    callback = httpx.get(page.headers["location"]).headers["location"]
    done = await http.get(callback, headers=as_header(set_cookies(page)))
    if sessions.WEB_COOKIE not in set_cookies(done):
        return done, {}
    assert urlsplit(done.headers["location"]).path == urlsplit(url).path
    cookie = web_cookie(done)
    return await http.get(done.headers["location"], headers=cookie), cookie


def field(page: httpx.Response, name: str) -> str:
    return re.search(rf'name="{name}"[^>]*value="([^"]*)"', page.text).group(1)


async def approve(http, page, cookie, **overrides) -> httpx.Response:
    form = {"req": field(page, "req"), "csrf": field(page, "csrf"), "label": field(page, "label"), "action": "approve"}
    return await http.post(
        "/oauth/consent", data={**form, **overrides}, headers={**cookie, "Origin": str(http.base_url)}
    )


async def get_code(http, client, verifier, cookie=None) -> tuple[str, dict, httpx.Response]:
    started = await http.get("/authorize", params=authorize_params(client, verifier))
    assert started.status_code == 302
    page, cookie = await to_consent(http, started.headers["location"], cookie or {})
    assert page.status_code == 200
    done = await approve(http, page, cookie)
    assert done.status_code == 303
    assert done.headers["location"].startswith(REDIRECT + "?")
    query = parse_qs(urlsplit(done.headers["location"]).query)
    assert query["state"] == ["st8"]
    return query["code"][0], cookie, page


async def exchange(http, client, code, verifier, redirect=REDIRECT) -> httpx.Response:
    return await http.post("/token", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect,
        "client_id": client["client_id"], "code_verifier": verifier,
    })


async def mcp_status(http, token: str) -> int:
    return (await http.post("/mcp", headers={"Authorization": f"Bearer {token}"}, json={})).status_code


@pytest.mark.anyio
async def test_mcp_login_flow(config):
    async with running(config) as (app, http):
        registered = await register(http)
        assert registered.status_code == 201
        client = registered.json()
        assert client["token_endpoint_auth_method"] == "none" and client.get("client_secret") is None

        verifier = secrets.token_urlsafe(48)
        code, cookie, page = await get_code(http, client, verifier)
        assert "Claude Code" in page.text and "localhost" in page.text
        assert field(page, "label") == "claude-code"
        assert "http://localhost:9999" in page.headers["content-security-policy"]

        issued = await exchange(http, client, code, verifier)
        assert issued.status_code == 200, issued.text
        token = issued.json()["access_token"]
        assert token.startswith("bk_") and "refresh_token" not in issued.json()
        assert (await exchange(http, client, code, verifier)).status_code == 401

        async with Client(f"{http.base_url}/mcp", auth=token) as agent:
            assert (await agent.call_tool("updates", {})).structured_content is not None

        db = app.state.board.db
        session = sessions.authenticate(db, token)
        assert (session.kind, session.label) == ("key", "claude-code")
        keys = (await http.get("/api/keys", headers=cookie)).json()["keys"]
        assert [k["label"] for k in keys] == ["claude-code"]
        dump = "\n".join(db.conn.iterdump())
        for secret in (token, code, "test_access_token_", "test_refresh_token_"):
            assert secret not in dump

        _, _, again = await get_code(http, client, verifier, cookie)
        assert field(again, "label") == "claude-code-2"

        revoked = await http.post(f"/api/keys/{session.id}/revoke", headers={**cookie, "Origin": str(http.base_url)})
        assert revoked.status_code == 200
        assert await mcp_status(http, token) == 401


@pytest.mark.anyio
async def test_discovery(config):
    async with running(config) as (app, http):
        base = str(http.base_url).rstrip("/")
        refused = await http.post("/mcp", json={})
        assert refused.status_code == 401
        metadata_url = f"{base}/.well-known/oauth-protected-resource/mcp"
        assert f'resource_metadata="{metadata_url}"' in refused.headers["www-authenticate"]

        resource = (await http.get(metadata_url)).json()
        assert resource["resource"] == f"{base}/mcp"
        assert [s.rstrip("/") for s in resource["authorization_servers"]] == [base]

        server = (await http.get("/.well-known/oauth-authorization-server")).json()
        assert server["code_challenge_methods_supported"] == ["S256"]
        assert server["token_endpoint_auth_methods_supported"] == ["none"]
        assert server["grant_types_supported"] == ["authorization_code"]
        assert server["registration_endpoint"] == f"{base}/register"


@pytest.mark.anyio
async def test_code_is_bound_to_verifier_client_and_redirect(config):
    async with running(config) as (app, http):
        client = (await register(http)).json()
        other = (await register(http, "Other", "http://127.0.0.1:7777/cb")).json()
        verifier = secrets.token_urlsafe(48)
        code, _, _ = await get_code(http, client, verifier)

        assert (await exchange(http, client, code, secrets.token_urlsafe(48))).status_code == 401
        assert (await exchange(http, other, code, verifier)).status_code == 401
        assert (await exchange(http, client, code, verifier, "http://localhost:9999/other")).status_code == 400
        assert (await exchange(http, client, code, verifier)).status_code == 200


@pytest.mark.anyio
async def test_consent_post_needs_origin_csrf_and_the_same_session(config):
    async with running(config) as (app, http):
        client = (await register(http)).json()
        started = await http.get("/authorize", params=authorize_params(client, secrets.token_urlsafe(48)))
        page, cookie = await to_consent(http, started.headers["location"], {})
        form = {"req": field(page, "req"), "csrf": field(page, "csrf"), "label": "x", "action": "approve"}

        _, other_cookie = await to_consent(http, started.headers["location"], {})
        attempts = [
            (form, {**cookie, "Origin": "https://evil.example"}),
            (form, cookie),
            ({**form, "csrf": ""}, {**cookie, "Origin": str(http.base_url)}),
            ({k: v for k, v in form.items() if k != "csrf"}, {**cookie, "Origin": str(http.base_url)}),
            (form, {**other_cookie, "Origin": str(http.base_url)}),
        ]
        for data, headers in attempts:
            refused = await http.post("/oauth/consent", data=data, headers=headers)
            assert refused.status_code == 403, (data, headers)
            assert "location" not in refused.headers
        assert (await approve(http, page, cookie)).status_code == 303


@pytest.mark.anyio
async def test_redirect_uris(config):
    async with running(config) as (app, http):
        for good in ("http://127.0.0.1:1234/cb", "http://localhost/cb", "https://app.example/cb"):
            assert (await register(http, redirect=good)).status_code == 201, good
        for bad in ("http://app.example/cb", "http://localhost@evil.example/cb", "javascript:alert(1)"):
            assert (await register(http, redirect=bad)).status_code == 400, bad

        confidential = await http.post("/register", json={"client_name": "c", "redirect_uris": [REDIRECT]})
        assert confidential.status_code == 201
        assert confidential.json()["token_endpoint_auth_method"] == "none" and not confidential.json().get("client_secret")
        assert "client_secret\":\"" not in "\n".join(app.state.board.db.conn.iterdump())

        client = (await register(http)).json()
        for unregistered in ("http://localhost:9999/elsewhere", "http://127.0.0.1:9999/callback"):
            refused = await http.get("/authorize", params=authorize_params(client, "v" * 43, unregistered))
            assert refused.status_code == 400 and "location" not in refused.headers
        other_port = await http.get("/authorize", params=authorize_params(client, "v" * 43, "http://localhost:4321/callback"))
        assert urlsplit(other_port.headers["location"]).path == "/oauth/consent"


@pytest.mark.anyio
async def test_inactive_person_never_reaches_consent(config, tmp_path):
    with stub_admin(tmp_path / "stub", STUB_LIFECYCLE="inactive") as inactive:
        async with running(replace(config, admin_url=inactive["url"])) as (app, http):
            client = (await register(http)).json()
            started = await http.get("/authorize", params=authorize_params(client, secrets.token_urlsafe(48)))
            page, cookie = await to_consent(http, started.headers["location"], {})
            assert page.status_code == 403 and not cookie
            assert app.state.board.db.conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


class Browser(OAuth):
    """fastmcp's client OAuth, with httpx standing in for the person at the browser."""

    def __init__(self, http, **kwargs):
        super().__init__(**kwargs)
        self.http, self.redirected = http, ""

    async def redirect_handler(self, authorization_url: str) -> None:
        started = await self.http.get(authorization_url)
        page, cookie = await to_consent(self.http, started.headers["location"], {})
        self.redirected = (await approve(self.http, page, cookie)).headers["location"]

    async def callback_handler(self) -> AuthorizationCodeResult:
        query = parse_qs(urlsplit(self.redirected).query)
        return AuthorizationCodeResult(code=query["code"][0], state=query["state"][0], iss=query.get("iss", [None])[0])


@pytest.mark.anyio
async def test_fastmcp_client_logs_in(config):
    async with running(config) as (app, http):
        async with Client(f"{http.base_url}/mcp", auth=Browser(http, client_name="fastmcp test")) as agent:
            assert (await agent.call_tool("updates", {})).structured_content is not None
        label = app.state.board.db.conn.execute("SELECT label FROM sessions WHERE kind = 'key'").fetchone()[0]
        assert label == "fastmcp-test"
