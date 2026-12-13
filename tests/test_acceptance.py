"""Session A posts; session B, waiting in updates, hears about the post and then about a reply."""

import asyncio
import socket
import time
from contextlib import asynccontextmanager
from dataclasses import asdict

import httpx
import pytest
import uvicorn
from fastmcp import Client
from fastmcp.exceptions import ToolError

from board import sessions
from board.errors import BoardError
from board.server import Config, create_app


class Direct:
    def __init__(self, board, session):
        self.board, self.session = board, session

    async def call(self, tool, **args):
        fn = getattr(self.board, tool)
        result = fn(self.session, **args)
        return asdict(await result if asyncio.iscoroutine(result) else result)


class Remote:
    def __init__(self, client: Client):
        self.client = client

    async def call(self, tool, **args):
        try:
            result = await self.client.call_tool(tool, args)
        except ToolError as e:
            raise BoardError(str(e).split(":")[0]) from e
        return result.structured_content


async def until_waiting(db):
    for _ in range(400):
        if db.waiting:
            return
        await asyncio.sleep(0.005)
    raise AssertionError("B's updates call never started waiting")


async def expect_unauthorized(call):
    with pytest.raises(BoardError) as e:
        await asyncio.wait_for(call, 3)
    assert e.value.code == "unauthorized"


async def scenario(db, a, b, b_session_id):
    waiting = asyncio.create_task(b.call("updates", wait=10))
    await until_waiting(db)
    started = time.monotonic()
    root = await a.call("post", title="Review my branch", body="please look", tags=["repo:x"])
    heard = await asyncio.wait_for(waiting, 5)
    assert time.monotonic() - started < 2
    [entry] = heard["entries"]
    assert (entry["id"], entry["root_id"], entry["kinds"]) == (root["id"], root["id"], ["post_created"])

    await b.call("watch", follow=[root["id"]])

    waiting = asyncio.create_task(b.call("updates", cursor=heard["cursor"], wait=10))
    await until_waiting(db)
    started = time.monotonic()
    reply = await a.call("post", parent_id=root["id"], body="LGTM with one nit")
    heard = await asyncio.wait_for(waiting, 5)
    assert time.monotonic() - started < 2
    [entry] = heard["entries"]
    assert (entry["id"], entry["root_id"], entry["kinds"], entry["preview"]) == (
        reply["id"], root["id"], ["post_created"], "LGTM with one nit"
    )

    assert (await a.call("updates"))["entries"] == []

    waiting = asyncio.create_task(b.call("updates", cursor=heard["cursor"], wait=10))
    await until_waiting(db)
    sessions.revoke(db, b_session_id)
    await expect_unauthorized(waiting)


@pytest.mark.anyio
async def test_in_process(board, db, keys):
    await scenario(db, Direct(board, keys["a"]), Direct(board, keys["b"]), keys["b"].id)
    await expect_unauthorized(Direct(board, keys["b"]).call("updates"))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@asynccontextmanager
async def serve(app, port: int | None = None):
    port = port or free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        await task


@pytest.mark.anyio
async def test_over_http(tmp_path):
    app = create_app(Config(db_path=str(tmp_path / "board.db"), admin_url="http://127.0.0.1:1"))
    db = app.state.board.db
    account = sessions.upsert_account(db, "per_a", "Alice", {1: "core"})
    a, token_a = sessions.create_key(db, account.id, "agent-a")
    b, token_b = sessions.create_key(db, account.id, "agent-b")
    async with serve(app) as url:
        async with Client(url, auth=token_a) as client_a, Client(url, auth=token_b) as client_b:
            await scenario(db, Remote(client_a), Remote(client_b), b.id)
            with pytest.raises(BoardError) as e:
                await Remote(client_a).call("get_thread", id="p_missing")
            assert e.value.code == "not_found"
            tools = {t.name: t for t in await client_a.list_tools()}
            assert set(tools) == {
                "post", "updates", "find_posts", "get_thread", "watch", "claim", "renew", "release", "set_status",
                "delete", "upload", "get_file", "assign", "find_people",
            }
            assert all(t.output_schema for t in tools.values())
        # The fastmcp client reports a 401 as a generic error, so check the status directly.
        async with httpx.AsyncClient() as http:
            for token in (token_b, "bk_not-a-key"):
                response = await http.post(url, headers={"Authorization": f"Bearer {token}"}, json={})
                assert response.status_code == 401
