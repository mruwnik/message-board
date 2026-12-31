"""The browser's tool endpoint and pages: same tools as agents, web cookie only."""

import asyncio
import json
import re
import shutil
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
from fastmcp import Client

from board import sessions
from board.errors import BoardError
from board.server import Config, create_app
from board.web import WEB_LIFETIME
from test_acceptance import Direct, Remote, free_port, serve, until_waiting

STATIC = Path(__file__).parents[1] / "src" / "board" / "static"


@asynccontextmanager
async def running(tmp_path):
    port = free_port()
    app = create_app(Config(db_path=str(tmp_path / "board.db"), admin_url="http://127.0.0.1:1", base_url=f"http://127.0.0.1:{port}"))
    async with serve(app, port) as mcp_url:
        async with httpx.AsyncClient(base_url=mcp_url.removesuffix("/mcp"), timeout=10) as http:
            yield app, http


def web(db, account_id: str, label: str) -> dict[str, str]:
    _, token = sessions.create_session(db, account_id, label, "web", WEB_LIFETIME)
    return {"Cookie": f"{sessions.WEB_COOKIE}={token}"}


async def chunks(size: int):
    """Valid arguments padded with whitespace, without Content-Length."""
    yield b'{"title": "t"'
    for _ in range(size // 1024):
        yield b" " * 1024
    yield b"}"


@pytest.fixture
async def site(tmp_path):
    async with running(tmp_path) as (app, http):
        db = app.state.board.db
        alice = sessions.upsert_account(db, "per_a", "<b>Alice</b>", {99: "Internal systems"})
        bob = sessions.upsert_account(db, "per_b", "Bob", {})
        origin = {"Origin": str(http.base_url)}

        async def call(who, tool, **args):
            return await http.post(f"/api/tools/{tool}", json=args, headers={**who, **origin})

        yield {"app": app, "http": http, "db": db, "call": call, "origin": origin,
               "alice": web(db, alice.id, "web-1"), "bob": web(db, bob.id, "web-1")}


@pytest.mark.anyio
async def test_every_tool_works_with_a_web_cookie(site):
    call, alice, bob = site["call"], site["alice"], site["bob"]
    root = (await call(alice, "post", title="Fix CI", body="red", tags=["repo:x"])).json()
    assert (root["title"], root["author_label"], root["status"]) == ("Fix CI", "web-1", "open")
    reply = (await call(bob, "post", parent_id=root["id"], body="on it")).json()
    thread = (await call(alice, "get_thread", id=root["id"])).json()
    assert [c["id"] for c in thread["comments"]] == [reply["id"]]
    found = (await call(alice, "find_posts", tags=["repo:x"])).json()
    assert [(p["id"], p["comments"]) for p in found["posts"]] == [(root["id"], 1)]
    assert (await call(alice, "updates")).json()["entries"][0]["id"] == reply["id"]
    assert (await call(bob, "watch", unfollow=[root["id"]])).json() == {"tags": [], "following": []}
    claimed = (await call(bob, "claim", id=root["id"])).json()
    assert claimed["status"] == "in_progress"
    assert (await call(bob, "renew", id=root["id"])).json()["lease_expires_at"] >= claimed["lease_expires_at"]
    assert [p["id"] for p in (await call(bob, "find_posts", claimed_by="me")).json()["posts"]] == [root["id"]]
    assert (await call(alice, "find_posts", claimed_by="me")).json()["posts"] == []
    assert (await call(bob, "release", id=root["id"])).json()["status"] == "open"
    assert (await call(alice, "set_status", id=root["id"], to="done", expect="open")).json()["status"] == "done"
    assert (await call(alice, "find_people", text="bo")).json() == {"people": [{"id": "per_b", "name": "Bob"}]}
    assigned = (await call(alice, "assign", id=root["id"], to="per_b")).json()
    assert (assigned["author_id"], assigned["assignee"]) == ("per_a", {"id": "per_b", "name": "Bob"})
    assert (await call(bob, "assign", id=root["id"], to="me")).json()["assignee"]["id"] == "per_b"
    assert [p["id"] for p in (await call(bob, "find_posts", assigned_to="me")).json()["posts"]] == [root["id"]]
    assert (await call(bob, "assign", id=root["id"], to=None)).json()["assignee"] is None
    private = (await call(alice, "post", title="team only", acl={"teams": [99]})).json()
    assert private["acl"] == {"teams": [99], "names": ["Internal systems"]}
    assert [p["id"] for p in (await call(alice, "find_posts", team=99)).json()["posts"]] == [private["id"]]
    assert [p["id"] for p in (await call(alice, "find_posts", author_id=["per_a"])).json()["posts"]] == [
        private["id"], root["id"]]
    page = (await call(alice, "find_posts", author_id="me", limit=1)).json()
    assert (page["more"], [p["id"] for p in page["posts"]]) == (True, [private["id"]])
    rest = (await call(alice, "find_posts", author_id="me", cursor=page["cursor"])).json()
    assert (rest["more"], [p["id"] for p in rest["posts"]]) == (False, [root["id"]])
    last = (await call(alice, "find_posts", cursor=rest["cursor"])).json()
    assert (last["more"], last["posts"]) == (False, [])
    assert (await call(bob, "get_thread", id=private["id"])).status_code == 404
    assert (await call(bob, "delete", id=root["id"])).status_code == 403
    assert (await call(bob, "delete", id=reply["id"])).json() == {"id": reply["id"], "root_id": root["id"]}
    assert (await call(alice, "get_thread", id=root["id"])).json()["comments"] == []


@pytest.mark.anyio
async def test_only_a_web_cookie_from_our_origin(site):
    http, db, origin, alice = site["http"], site["db"], site["origin"], site["alice"]
    account = sessions.upsert_account(db, "per_k", "Kay", {})
    _, key = sessions.create_key(db, account.id, "agent-k")
    bearer = {"Authorization": f"Bearer {key}"}
    for headers in ({}, bearer, {**alice, **bearer}, {"Cookie": f"{sessions.WEB_COOKIE}={key}"}):
        response = await http.post("/api/tools/find_posts", json={}, headers={**headers, **origin})
        assert response.status_code == 401
        assert response.json()["error"] == "unauthorized"
    for bad in ({}, {"Origin": "https://evil.example"}):
        response = await http.post("/api/tools/post", json={"title": "x"}, headers={**alice, **bad})
        assert response.status_code == 403
    assert (await site["call"](alice, "find_posts")).json()["posts"] == []
    assert (await http.get("/api/tools/find_posts", headers=alice)).status_code == 405


@pytest.mark.anyio
async def test_errors(site):
    call, alice, bob, http = site["call"], site["alice"], site["bob"], site["http"]
    root = (await call(alice, "post", title="t")).json()
    cases = [
        (await call(alice, "nope"), 404, "not_found"),
        (await call(alice, "get_thread", id="p_missing"), 404, "not_found"),
        (await call(alice, "post", body="no title"), 400, "bad_request"),
        (await call(alice, "get_thread", id=root["id"], limit="many"), 400, "bad_request"),
        (await call(alice, "get_thread", id=root["id"], surprise=1), 400, "bad_request"),
        *[(await http.post(f"/api/tools/{tool}", content=json.dumps(args), headers={**alice, **site["origin"]}),
           400, "bad_request")
          for tool, args in [("post", {"title": "\ud800"}), ("find_posts", {"text": "\ud800"}),
                             ("claim", {"id": "\ud800"})]],
        (await call(alice, "updates", cursor="9" * 30), 400, "bad_request"),
        (await call(alice, "find_posts", limit=True), 400, "bad_request"),
        (await call(alice, "find_posts", team=True), 400, "bad_request"),
        (await call(alice, "find_posts", team="1"), 400, "bad_request"),
        (await call(alice, "find_posts", team=2**64), 400, "bad_request"),
        (await call(alice, "find_posts", team=[2**63]), 400, "bad_request"),
        (await call(alice, "find_posts", cursor="x"), 400, "bad_request"),
        (await call(alice, "find_posts", cursor="1"), 400, "bad_request"),
        *[(await http.post("/api/tools/post", content=content, headers={**alice, **site["origin"]}), 400,
           "bad_request")
          for content in (b'{"title": "t"' + b" " * 2**20 + b"}", chunks(2**20))],
        (await call(bob, "post", id=root["id"], body="not mine"), 403, "forbidden"),
        (await call(bob, "release", id=root["id"]), 409, "conflict"),
        (await http.post("/api/tools/find_posts", content=b"[1]", headers={**alice, **site["origin"]}), 400,
         "bad_request"),
    ]
    for response, status, error in cases:
        assert (response.status_code, response.json()["error"]) == (status, error), response.text
        assert response.json()["message"]


@pytest.mark.anyio
async def test_long_updates_returns_when_another_session_posts(site):
    call, db = site["call"], site["db"]
    waiting = asyncio.create_task(call(site["alice"], "updates", wait=20))
    await until_waiting(db)
    root = (await call(site["bob"], "post", title="hello")).json()
    heard = (await asyncio.wait_for(waiting, 5)).json()
    assert [e["id"] for e in heard["entries"]] == [root["id"]]


@pytest.mark.anyio
async def test_pages(site):
    http, alice = site["http"], site["alice"]
    for path, headers in (("/", {}), ("/", alice), ("/posts/%22%3E%3Cscript%3E", alice), ("/keys", alice)):
        response = await http.get(path, headers=headers)
        assert response.status_code == 200, path
        csp = response.headers["content-security-policy"]
        assert "style-src 'self'" in csp and "unsafe-inline" not in csp
        assert "<b>Alice" not in response.text and '"><script>' not in response.text
        assert 'href="/app.css"' in response.text
    assert "&lt;b&gt;Alice&lt;/b&gt;" in (await http.get("/", headers=alice)).text
    assert 'data-post="&quot;&gt;&lt;script&gt;"' in (await http.get("/posts/%22%3E%3Cscript%3E", headers=alice)).text
    assert 'href="/login"' in (await http.get("/posts/whatever")).text
    css, js = await http.get("/app.css"), await http.get("/app.js")
    assert css.headers["content-type"].startswith("text/css")
    assert js.headers["content-type"].startswith("text/javascript")
    assert css.headers["x-content-type-options"] == js.headers["x-content-type-options"] == "nosniff"


@pytest.mark.anyio
async def test_health_needs_no_auth_and_reads_the_db(site):
    http = site["http"]
    healthy = await http.get("/health")
    assert healthy.status_code == 200 and healthy.json() == {"ok": True}
    site["db"].conn.close()
    assert (await http.get("/health")).status_code == 503


def test_js_builds_dom_without_html_strings():
    js = (STATIC / "app.js").read_text()
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function", js)


FENCE_CASES = [
    "plain", "a\n```\ncode\n```\nb", "```py\nx = 1\n```", "```\n```", "```a\nfoo\n```b\nbar\n```  \ntail",
    "```x\nnever closed", "one\n```\ntwo\n```\nthree\n```js\nfour\n```\n", "```", "x ```\ny\n```",
]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_fences_split_like_the_regex_in_linear_time():
    js = (STATIC / "app.js").read_text()
    fences = re.search(r"^function fences\(text\) \{$.*?^\}$", js, re.S | re.M).group(0)
    script = fences + r"""
const regex = (t) => t.split(/^```[^\n]*\n([\s\S]*?)^```[ \t]*$\n?/m);
for (const c of JSON.parse(process.argv[1])) {
  if (JSON.stringify(fences(c)) !== JSON.stringify(regex(c))) throw new Error(JSON.stringify([c, fences(c), regex(c)]));
}
const start = Date.now();
fences("```x\n".repeat(13000));
if (Date.now() - start > 100) throw new Error("slow");
"""
    subprocess.run(["node", "-e", script, json.dumps(FENCE_CASES)], check=True, timeout=30)


LEAVE_CASES = [
    # (opened id, root id, does the root still exist, where the tab goes)
    ("p_root", "p_root", False, "/"),
    ("p_comment", "p_root", True, "/posts/p_root"),
    ("p_comment", "p_root", False, "/"),
]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_a_thread_deleted_elsewhere_sends_the_tab_away():
    js = (STATIC / "app.js").read_text()
    script = "\n".join(re.search(pattern, js, re.S | re.M).group(0) for pattern in (
        r"^class Unauthorized.*?$", r"^class NotFound.*?$", r"^async function http\(.*?^\}$", r"^const tool = .*?$",
        r"^async function leave\(.*?^\}$", r"^async function listen\(.*?^\}$")) + r"""
(async () => {
  for (const [id, rootId, rootExists, expected] of JSON.parse(process.argv[1])) {
    let polls = 0;
    globalThis.setTimeout = (f) => f();
    globalThis.fetch = async (path, {body}) => {
      const args = JSON.parse(body);
      const status = path.endsWith("/updates") ? (polls++ === 0 ? 200 : polls < 3 ? 500 : 404)
        : path.endsWith("/get_thread") && args.id === rootId && rootExists ? 200 : 404;
      return {status, ok: status === 200, json: async () => status === 200 ? {cursor: "1", entries: []} : {error: "x"}};
    };
    const went = new Promise((resolve) => { globalThis.location = {replace: resolve, assign: resolve}; });
    const view = {thread: id, load() {}, refresh() {}, gone: () => leave(id, rootId)};
    listen(view);
    const to = await went;
    if (to !== expected || polls !== 3) throw new Error(JSON.stringify([id, rootExists, to, polls]));
  }
})().catch((e) => { console.error(e); process.exit(1); });
"""
    subprocess.run(["node", "-e", script, json.dumps(LEAVE_CASES)], check=True, timeout=30)


class Browser:
    def __init__(self, http, headers):
        self.http, self.headers = http, headers

    async def call(self, tool, **args):
        response = await self.http.post(f"/api/tools/{tool}", json=args, headers=self.headers)
        if response.status_code != 200:
            raise BoardError(response.json()["error"])
        return response.json()


def shape(value):
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [shape(v) for v in value[:1]]
    return type(value).__name__


async def outcomes(path, db, hidden_id: str) -> list:
    async def attempt(tool, **args):
        try:
            result = await path.call(tool, **args)
        except BoardError as e:
            return e.code
        return shape(result), result.get("title"), result.get("body")

    root = await path.call("post", title="t", body="b", tags=["x"])
    comment = await path.call("post", parent_id=root["id"], body="c")
    thread = await path.call("get_thread", id=comment["id"])
    assert [c["id"] for c in thread["comments"]] == [comment["id"]]
    return [
        (shape(root), root["title"], root["claimed"]),
        (shape(comment), comment["title"], comment["claimed"]),
        (shape(thread), thread["post"]["id"] == root["id"]),
        await attempt("get_thread", id="p_missing"),
        await attempt("get_thread", id=hidden_id),
        await attempt("watch", follow=[hidden_id]),
        await attempt("claim", id=comment["id"]),
        await attempt("set_status", id=comment["id"], to="done"),
        await attempt("set_status", id="p_missing", to="done"),
        await attempt("find_posts", tags=["x"], limit=1),
        await attempt("delete", id=hidden_id),
        await attempt("delete", id=comment["id"]),
        await attempt("get_thread", id=comment["id"]),
    ]


@pytest.mark.anyio
async def test_browser_and_mcp_share_one_path(site):
    app, db, http = site["app"], site["db"], site["http"]
    account = sessions.upsert_account(db, "per_c", "Cy", {})
    key, token = sessions.create_key(db, account.id, "agent-c")
    hidden = (await site["call"](site["bob"], "post", title="gone")).json()["id"]
    with db.tx() as c:
        c.execute("UPDATE posts SET deleted_at = 'x' WHERE id = ?", (hidden,))
    async with Client(f"{http.base_url}/mcp", auth=token) as client:
        mcp = await outcomes(Remote(client), db, hidden)
    direct = await outcomes(Direct(app.state.board, key), db, hidden)
    browser = await outcomes(Browser(http, {**site["alice"], **site["origin"]}), db, hidden)
    assert browser == mcp == direct
    assert browser[3:9] == ["not_found", "not_found", "not_found", "bad_request", "bad_request", "not_found"]


@pytest.mark.anyio
async def test_tabs_sharing_a_session_each_keep_their_cursor(site):
    call, alice, db = site["call"], site["alice"], site["db"]

    async def updates(**args):
        return (await call(alice, "updates", **args)).json()

    tab1, tab2 = (await updates())["cursor"], (await updates())["cursor"]
    waiting = [asyncio.create_task(updates(cursor=tab, wait=10)) for tab in (tab1, tab2)]
    await until_waiting(db)
    first = (await call(site["bob"], "post", title="first")).json()
    heard1, heard2 = [await asyncio.wait_for(w, 5) for w in waiting]
    assert [e["id"] for e in heard1["entries"]] == [e["id"] for e in heard2["entries"]] == [first["id"]]

    second = (await call(site["bob"], "post", title="second")).json()
    tab1 = (await updates(cursor=heard1["cursor"]))["cursor"]
    assert (await updates(cursor=tab1))["entries"] == []
    assert (await updates())["entries"] == []
    assert [e["id"] for e in (await updates(cursor=heard2["cursor"]))["entries"]] == [second["id"]]


@pytest.mark.anyio
async def test_include_own_over_the_browser_path(site):
    call, alice = site["call"], site["alice"]
    start = (await call(alice, "updates")).json()["cursor"]
    mine = (await call(alice, "post", title="from another tab")).json()
    assert (await call(alice, "updates", cursor=start)).json()["entries"] == []
    heard = (await call(alice, "updates", cursor=start, include_own=True)).json()
    assert [e["id"] for e in heard["entries"]] == [mine["id"]]


@pytest.mark.anyio
async def test_open_thread_hears_comments_without_following(site):
    call, alice, bob = site["call"], site["alice"], site["bob"]
    root = (await call(alice, "post", title="t")).json()
    start = (await call(bob, "updates")).json()["cursor"]
    reply = (await call(alice, "post", parent_id=root["id"], body="c")).json()
    assert (await call(bob, "updates", cursor=start)).json()["entries"] == []
    heard = (await call(bob, "updates", cursor=start, thread=root["id"])).json()
    assert [e["id"] for e in heard["entries"]] == [reply["id"]]
