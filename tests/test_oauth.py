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

from board import oauth, sessions
from board.server import create_app
from board.web import challenge
from test_acceptance import free_port, serve
from test_web import admin, as_header, config, log_in, running, set_cookies, stub_admin  # noqa: F401

REDIRECT = "http://localhost:9999/callback"


async def register(http, name="Claude Code", redirect: str | list[str] = REDIRECT) -> httpx.Response:
    return await http.post("/register", json={
        "client_name": name, "redirect_uris": redirect if isinstance(redirect, list) else [redirect], "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code"], "response_types": ["code"],
    })


def authorize_params(client: dict, verifier: str, redirect: str = REDIRECT) -> dict:
    return {
        "response_type": "code", "client_id": client["client_id"], "redirect_uri": redirect,
        "code_challenge": challenge(verifier), "code_challenge_method": "S256", "state": "st8",
    }


async def start(http, client, verifier, jar: dict, redirect: str = REDIRECT, **params) -> httpx.Response:
    """The MCP client sends the browser to /authorize; jar holds that browser's cookies."""
    started = await http.get(
        "/authorize", params={**authorize_params(client, verifier, redirect), **params}, headers=as_header(jar)
    )
    jar.update(set_cookies(started))
    return started


async def to_consent(http, url: str, jar: dict) -> httpx.Response:
    """GETs a consent URL, logging in through the stub first as the board asks."""
    page = await http.get(url, headers=as_header(jar))
    if page.status_code != 303:
        return page
    callback = httpx.get(page.headers["location"]).headers["location"]
    done = await http.get(callback, headers=as_header({**jar, **set_cookies(page)}))
    if sessions.WEB_COOKIE not in set_cookies(done):
        return done
    assert done.headers["location"] == urlsplit(url)._replace(scheme="", netloc="").geturl()
    jar[sessions.WEB_COOKIE] = set_cookies(done)[sessions.WEB_COOKIE]
    return await http.get(done.headers["location"], headers=as_header(jar))


def field(page: httpx.Response, name: str) -> str:
    return re.search(rf'name="{name}"[^>]*value="([^"]*)"', page.text).group(1)


def form(page: httpx.Response) -> dict:
    return {"req": field(page, "req"), "csrf": field(page, "csrf"), "label": field(page, "label"), "action": "approve"}


async def approve(http, page, jar: dict) -> httpx.Response:
    return await http.post("/oauth/consent", data=form(page), headers={**as_header(jar), "Origin": str(http.base_url)})


async def get_code(http, client, verifier, jar: dict) -> tuple[str, httpx.Response]:
    started = await start(http, client, verifier, jar)
    assert started.status_code == 302 and urlsplit(started.headers["location"]).path == "/oauth/consent"
    page = await to_consent(http, started.headers["location"], jar)
    assert page.status_code == 200
    done = await approve(http, page, jar)
    assert done.status_code == 303
    assert done.headers["location"].startswith(REDIRECT + "?")
    query = parse_qs(urlsplit(done.headers["location"]).query)
    assert query["state"] == ["st8"]
    return query["code"][0], page


async def exchange(http, client, code, verifier, redirect=REDIRECT) -> httpx.Response:
    return await http.post("/token", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect,
        "client_id": client["client_id"], "code_verifier": verifier,
    })


async def mcp_status(http, token: str) -> int:
    return (await http.post("/mcp", headers={"Authorization": f"Bearer {token}"}, json={})).status_code


@pytest.mark.anyio
async def test_mcp_login_flow(config, admin):
    async with running(config) as (app, http):
        registered = await register(http)
        assert registered.status_code == 201
        client = registered.json()
        assert client["token_endpoint_auth_method"] == "none" and client.get("client_secret") is None

        verifier, jar = secrets.token_urlsafe(48), {}
        code, page = await get_code(http, client, verifier, jar)
        assert "Claude Code" in page.text and "localhost:9999" in page.text
        assert field(page, "label") == "claude-code"
        assert "http://localhost:9999" in page.headers["content-security-policy"]

        issued = await exchange(http, client, code, verifier)
        assert issued.status_code == 200, issued.text
        token = issued.json()["access_token"]
        assert token.startswith("bk_") and "refresh_token" not in issued.json()
        assert (await exchange(http, client, code, verifier)).status_code == 401
        refresh = await http.post("/token", data={
            "grant_type": "refresh_token", "refresh_token": token, "client_id": client["client_id"],
        })
        assert refresh.status_code >= 400

        async with Client(f"{http.base_url}/mcp", auth=token) as agent:
            assert (await agent.call_tool("updates", {})).structured_content is not None

        db = app.state.board.db
        session = sessions.authenticate(db, token)
        assert (session.kind, session.label) == ("key", "claude-code")
        keys = (await http.get("/api/keys", headers=as_header(jar))).json()["keys"]
        assert [k["label"] for k in keys] == ["claude-code"]
        dump = "\n".join(db.conn.iterdump())
        for secret in (token, code, "test_access_token_", "test_refresh_token_"):
            assert secret not in dump

        # Every authorization goes through admin and consent again, even with a live web session, so admin's
        # teams and lifecycle are read at each MCP login.
        teams = db.conn.execute("SELECT teams FROM accounts").fetchone()[0]
        with db.tx() as c:
            c.execute("UPDATE accounts SET teams = '[]'")
        calls_before = admin["calls"].read_text().split()
        _, again = await get_code(http, client, verifier, jar)
        assert field(again, "label") == "claude-code-2"
        assert admin["calls"].read_text().split()[len(calls_before):] == ["my_profile", "my_teams"]
        assert db.conn.execute("SELECT teams FROM accounts").fetchone()[0] == teams

        revoked = await http.post(
            f"/api/keys/{session.id}/revoke", headers={**as_header(jar), "Origin": str(http.base_url)}
        )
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
async def test_pkce_must_be_s256(config):
    async with running(config) as (app, http):
        client = (await register(http)).json()
        plain = await start(http, client, "v" * 43, {}, code_challenge="v" * 43, code_challenge_method="plain")
        missing = await http.get(
            "/authorize", params={k: v for k, v in authorize_params(client, "v" * 43).items() if k != "code_challenge"}
        )
        for refused in (plain, missing):
            query = parse_qs(urlsplit(refused.headers["location"]).query)
            assert refused.headers["location"].startswith(REDIRECT + "?") and query["error"] == ["invalid_request"]
            assert "code" not in query


@pytest.mark.anyio
async def test_code_is_bound_to_verifier_client_and_redirect(config):
    async with running(config) as (app, http):
        client = (await register(http)).json()
        other = (await register(http, "Other", "http://127.0.0.1:7777/cb")).json()
        verifier = secrets.token_urlsafe(48)
        code, _ = await get_code(http, client, verifier, {})

        assert (await exchange(http, client, code, secrets.token_urlsafe(48))).status_code == 401
        assert (await exchange(http, other, code, verifier)).status_code == 401
        assert (await exchange(http, client, code, verifier, "http://localhost:9999/other")).status_code == 400
        assert (await exchange(http, client, code, verifier)).status_code == 200


@pytest.mark.anyio
async def test_consent_post_needs_origin_csrf_and_the_same_session(config):
    async with running(config) as (app, http):
        client = (await register(http)).json()
        jar = {}
        started = await start(http, client, secrets.token_urlsafe(48), jar)
        page = await to_consent(http, started.headers["location"], jar)
        data = form(page)
        # The same browser after logging in again: same authorization request, another web session.
        relogged = {k: v for k, v in jar.items() if k != sessions.WEB_COOKIE}
        latest = await to_consent(http, started.headers["location"], relogged)
        assert latest.status_code == 200
        # Only the latest admin login counts, so the older session is sent back to admin, ticket or not.
        for url in (started.headers["location"], started.headers["location"] + "&login=junk"):
            assert (await http.get(url, headers=as_header(jar))).status_code == 303

        origin = {"Origin": str(http.base_url)}
        attempts = [
            (data, {**as_header(jar), "Origin": "https://evil.example"}),
            (data, as_header(jar)),
            ({**data, "csrf": ""}, {**as_header(jar), **origin}),
            ({**data, "csrf": "\u00e9"}, {**as_header(jar), **origin}),
            ({k: v for k, v in data.items() if k != "csrf"}, {**as_header(jar), **origin}),
            (data, {**as_header(relogged), **origin}),
        ]
        for body, headers in attempts:
            refused = await http.post("/oauth/consent", data=body, headers=headers)
            assert refused.status_code == 403, (body, headers)
            assert "location" not in refused.headers
        assert (await approve(http, page, jar)).status_code == 403
        assert (await approve(http, latest, relogged)).status_code == 303


@pytest.mark.anyio
async def test_consent_opened_twice_before_login(config):
    async with running(config) as (app, http):
        client = (await register(http)).json()
        jar = {}
        url = (await start(http, client, secrets.token_urlsafe(48), jar)).headers["location"]
        first = await http.get(url, headers=as_header(jar))
        await http.get(url, headers=as_header(jar))
        callback = httpx.get(first.headers["location"]).headers["location"]
        done = await http.get(callback, headers=as_header({**jar, **set_cookies(first)}))
        jar[sessions.WEB_COOKIE] = set_cookies(done)[sessions.WEB_COOKIE]
        assert (await http.get(done.headers["location"], headers=as_header(jar))).status_code == 200


@pytest.mark.anyio
async def test_consent_is_bound_to_the_browser_that_started_it(config):
    """Login CSRF: an attacker starts a flow and sends the consent link to someone else."""
    async with running(config) as (app, http):
        client = (await register(http)).json()
        attacker, victim = {}, {}
        started = await start(http, client, secrets.token_urlsafe(48), attacker)
        victim[sessions.WEB_COOKIE] = set_cookies(await log_in(http))[sessions.WEB_COOKIE]
        url = started.headers["location"]
        assert (await http.get(url, headers=as_header(victim))).status_code == 403

        page = await to_consent(http, url, attacker)
        foreign = {**victim, **{k: v for k, v in attacker.items() if k != sessions.WEB_COOKIE}}
        assert (await to_consent(http, url, foreign)).status_code == 200
        posted = await http.post(
            "/oauth/consent", data=form(page), headers={**as_header(victim), "Origin": str(http.base_url)}
        )
        assert posted.status_code == 403 and "location" not in posted.headers


@pytest.mark.anyio
async def test_requests_awaiting_consent_are_capped(config, monkeypatch):
    monkeypatch.setattr(oauth, "MAX_PENDING", 2)
    async with running(config) as (app, http):
        client = (await register(http)).json()
        jar = {}
        oldest = (await start(http, client, secrets.token_urlsafe(48), jar)).headers["location"]
        for _ in range(2):
            newest = (await start(http, client, secrets.token_urlsafe(48), jar)).headers["location"]
        assert (await to_consent(http, oldest, jar)).status_code == 403
        assert (await to_consent(http, newest, jar)).status_code == 200


@pytest.mark.anyio
async def test_client_metadata_is_bounded(config):
    async with running(config) as (app, http):
        many = [f"http://localhost:9999/callback/{i:04}" for i in range(200)]
        assert (await register(http, redirect=many)).status_code == 400
        assert (await register(http, redirect=many[:10])).status_code == 201


@pytest.mark.anyio
async def test_client_name_is_bounded_and_escaped(config):
    async with running(config) as (app, http):
        assert (await register(http, "n" * 101)).status_code == 400
        assert (await register(http, "n" * 100)).status_code == 201
        client = (await register(http, '<img src=x onerror="alert(1)">Claude')).json()
        jar = {}
        started = await start(http, client, secrets.token_urlsafe(48), jar)
        page = await to_consent(http, started.headers["location"], jar)
        assert page.status_code == 200
        assert "<img" not in page.text and "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;Claude" in page.text
        assert sessions.LABEL_RE.fullmatch(field(page, "label"))


@pytest.mark.anyio
async def test_oauth_session_has_no_admin_rights(config):
    async with running(replace(config, admin_account_ids=("per_stub123",))) as (app, http):
        client = (await register(http)).json()
        verifier, jar = secrets.token_urlsafe(48), {}
        code, _ = await get_code(http, client, verifier, jar)
        token = (await exchange(http, client, code, verifier)).json()["access_token"]

        origin = {"Origin": str(http.base_url)}
        for credentials in (
            {"Authorization": f"Bearer {token}"},
            as_header({sessions.ADMIN_COOKIE: token}),
            as_header({sessions.WEB_COOKIE: token}),
        ):
            assert (await http.get("/admin/api/sessions", headers=credentials)).status_code == 401
            assert (await http.post("/admin/session", headers={**credentials, **origin})).status_code == 401
        started = await http.post("/admin/session", headers={**as_header(jar), **origin})
        assert started.status_code == 200
        # Only key sessions are bearer tokens, so a browser or admin cookie value is no MCP credential.
        assert await mcp_status(http, token) != 401
        for cookie_token in (jar[sessions.WEB_COOKIE], set_cookies(started)[sessions.ADMIN_COOKIE]):
            assert await mcp_status(http, cookie_token) == 401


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
            refused = await start(http, client, "v" * 43, {}, unregistered)
            assert refused.status_code == 400 and "location" not in refused.headers
        other_port = await start(http, client, "v" * 43, {}, "http://localhost:4321/callback")
        assert urlsplit(other_port.headers["location"]).path == "/oauth/consent"


@pytest.mark.anyio
async def test_inactive_person_never_reaches_consent(config, tmp_path):
    with stub_admin(tmp_path / "stub", STUB_LIFECYCLE="inactive") as inactive:
        async with running(replace(config, admin_url=inactive["url"])) as (app, http):
            client = (await register(http)).json()
            jar = {}
            started = await start(http, client, secrets.token_urlsafe(48), jar)
            page = await to_consent(http, started.headers["location"], jar)
            assert page.status_code == 403 and sessions.WEB_COOKIE not in jar
            assert app.state.board.db.conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


class Browser(OAuth):
    """fastmcp's client OAuth, with httpx standing in for the person at the browser."""

    def __init__(self, http, **kwargs):
        super().__init__(**kwargs)
        self.http, self.redirected = http, ""

    async def redirect_handler(self, authorization_url: str) -> None:
        jar = {}
        started = await self.http.get(authorization_url)
        jar.update(set_cookies(started))
        page = await to_consent(self.http, started.headers["location"], jar)
        self.redirected = (await approve(self.http, page, jar)).headers["location"]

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


@pytest.mark.anyio
@pytest.mark.parametrize("proxy_headers", [
    {"Host": "127.0.0.1:8000"},
    {"Host": "board.example"},
    {"Host": "127.0.0.1:8000", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "board.example"},
])
async def test_urls_and_cookies_come_from_base_url_behind_a_tls_proxy(config, proxy_headers):
    """uvicorn sees plain http with whatever Host traefik forwards; none of that may reach a URL or cookie."""
    base = "https://board.example"

    def secure_cookies(response: httpx.Response) -> dict[str, str]:
        for header in response.headers.get_list("set-cookie"):
            assert "secure" in {p.strip().lower() for p in header.split(";")}, header
        return set_cookies(response)

    def ours(location: str) -> str:
        """A Location on the board is relative or under base; returns its path and query."""
        assert (location.startswith("/") and not location.startswith("//")) or location.startswith(f"{base}/"), location
        parts = urlsplit(location)
        return f"{parts.path}?{parts.query}" if parts.query else parts.path

    port = free_port()
    async with serve(create_app(replace(config, base_url=base)), port):
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", headers=proxy_headers, timeout=10) as http:
            refused = await http.post("/mcp", json={})
            assert refused.status_code == 401
            metadata_url = f"{base}/.well-known/oauth-protected-resource/mcp"
            assert f'resource_metadata="{metadata_url}"' in refused.headers["www-authenticate"]

            resource = (await http.get("/.well-known/oauth-protected-resource/mcp")).json()
            assert resource["resource"] == f"{base}/mcp"
            assert [s.rstrip("/") for s in resource["authorization_servers"]] == [base]
            server = (await http.get("/.well-known/oauth-authorization-server")).json()
            assert server["issuer"].rstrip("/") == base
            for key in ("authorization_endpoint", "token_endpoint", "registration_endpoint"):
                assert server[key].startswith(f"{base}/"), key

            to_admin = await http.get("/login")
            assert parse_qs(urlsplit(to_admin.headers["location"]).query)["redirect_uri"] == [f"{base}/auth/callback"]
            callback = httpx.get(to_admin.headers["location"]).headers["location"]
            assert callback.startswith(f"{base}/auth/callback?")
            done = await http.get(ours(callback), headers=as_header(secure_cookies(to_admin)))
            assert done.status_code == 303
            ours(done.headers["location"])
            jar = {sessions.WEB_COOKIE: secure_cookies(done)[sessions.WEB_COOKIE]}

            client = (await register(http)).json()
            started = await start(http, client, secrets.token_urlsafe(48), jar)
            assert started.headers["location"].startswith(f"{base}/oauth/consent?")
            secure_cookies(started)

            for origin, status in ((base, 200), (f"http://127.0.0.1:{port}", 403), ("http://board.example", 403)):
                tool = await http.post("/api/tools/find_posts", json={}, headers={**as_header(jar), "Origin": origin})
                assert tool.status_code == status, origin
            cross = await http.post("/logout", headers={**as_header(jar), "Origin": "http://board.example"})
            assert cross.status_code == 403
            logout = await http.post("/logout", headers={**as_header(jar), "Origin": base})
            assert logout.status_code == 303
            ours(logout.headers["location"])
            secure_cookies(logout)

            for path in ("/login/", "/mcp/", "/keys/", "/.well-known/oauth-authorization-server/"):
                response = await http.get(path)
                if "location" in response.headers:
                    ours(response.headers["location"])
