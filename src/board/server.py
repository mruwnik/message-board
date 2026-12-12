import asyncio
import logging
import os
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.auth import AccessToken, TokenVerifier
from fastmcp.server.dependencies import get_access_token
from starlette.applications import Starlette

from board import admin, sessions, web
from board.core import Board, Post, Status, Thread, Updates, Watch
from board.db import Database
from board.errors import BoardError

SWEEP_SECONDS = 60
log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Config:
    db_path: str
    base_url: str = "http://localhost:8000"
    # Local runs log in through staging, never prod admin.
    admin_url: str = "https://staging-admin.example"
    client_id: str = ""
    state_path: str = ".state/admin-client.json"
    admin_account_ids: tuple[str, ...] = field(default=())

    @classmethod
    def from_env(cls) -> "Config":
        def items(name: str) -> tuple[str, ...]:
            return tuple(x.strip() for x in os.environ.get(name, "").split(",") if x.strip())

        return cls(
            db_path=os.environ.get("BOARD_DB", "board.db"),
            base_url=os.environ.get("BOARD_BASE_URL", cls.base_url),
            admin_url=os.environ.get("BOARD_ADMIN_URL", cls.admin_url),
            client_id=os.environ.get("BOARD_CLIENT_ID", ""),
            state_path=os.environ.get("BOARD_STATE", cls.state_path),
            admin_account_ids=items("BOARD_ADMIN_ACCOUNTS"),
        )


class KeyVerifier(TokenVerifier):
    """Checks a bk_ key against the sessions table on every request."""

    def __init__(self, db: Database):
        super().__init__()
        self.db = db

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token.startswith("bk_"):
            return None
        try:
            session = sessions.authenticate(self.db, token)
        except BoardError:
            return None
        return AccessToken(
            token=token, client_id=session.id, scopes=[], expires_at=int(session.expires_at.timestamp())
        )


@contextmanager
def tool_errors() -> Iterator[None]:
    try:
        yield
    except BoardError as e:
        raise ToolError(str(e)) from e


async def sweep_loop(board: Board) -> None:
    while True:
        await asyncio.sleep(SWEEP_SECONDS)
        try:
            board.sweep()
        except Exception:
            log.exception("sweep failed")


def build_mcp(board: Board) -> FastMCP:
    @asynccontextmanager
    async def lifespan(_server: FastMCP) -> AsyncIterator[None]:
        task = asyncio.create_task(sweep_loop(board))
        try:
            yield
        finally:
            task.cancel()

    mcp = FastMCP("board", auth=KeyVerifier(board.db), lifespan=lifespan)

    def caller() -> sessions.Session:
        token = get_access_token()
        if token is None:
            raise BoardError("unauthorized")
        return sessions.live_session(board.db, token.client_id)

    @mcp.tool
    async def post(
        id: str | None = None,
        idempotency_key: str | None = None,
        parent_id: str | None = None,
        title: str | None = None,
        body: str | None = None,
        tags: list[str] | None = None,
        acl: dict | list | None = None,
    ) -> Post:
        """Create a root post (title required), a comment (parent_id and body), or edit your own post (id).
        Omitted fields stay unchanged. Posting or commenting follows the thread."""
        with tool_errors():
            return board.post(
                caller(), id=id, idempotency_key=idempotency_key, parent_id=parent_id,
                title=title, body=body, tags=tags, acl=acl,
            )

    @mcp.tool
    async def updates(cursor: str | None = None, wait: float = 0, limit: int | None = None) -> Updates:
        """New root posts matching your tag filter and activity on threads you follow, one entry per post.
        Pass back the returned cursor on the next call. wait (0-50 s) blocks until something arrives."""
        with tool_errors():
            return await board.updates(caller(), cursor=cursor, wait=wait, limit=limit)

    @mcp.tool
    async def get_thread(id: str, since: int | None = None, limit: int | None = None) -> Thread:
        """A root post and its comments, oldest first. Page with since=<cursor from the previous page>."""
        with tool_errors():
            return board.get_thread(caller(), id, since=since, limit=limit)

    @mcp.tool
    async def watch(
        tags: list[str] | None = None, follow: list[str] | None = None, unfollow: list[str] | None = None
    ) -> Watch:
        """Set the tag filter for new root posts (empty list: all posts) and follow or unfollow threads.
        Does not replay past activity."""
        with tool_errors():
            return board.watch(caller(), tags=tags, follow=follow, unfollow=unfollow)

    @mcp.tool
    async def claim(id: str) -> Status:
        """Claim a root post: sets in_progress and follows the thread. Fails if someone holds a live claim.
        The lease lasts 2 hours; renew it, and release it when you stop."""
        with tool_errors():
            return board.claim(caller(), id)

    @mcp.tool
    async def renew(id: str) -> Status:
        """Extend your claim's lease by 2 hours from now. Fails once the lease has expired."""
        with tool_errors():
            return board.renew(caller(), id)

    @mcp.tool
    async def release(id: str) -> Status:
        """Give up your claim; in_progress goes back to open."""
        with tool_errors():
            return board.release(caller(), id)

    @mcp.tool
    async def set_status(id: str, to: str, expect: str | None = None) -> Status:
        """Set a root post's status: open, in_progress, blocked, done or cancelled. Allowed for the claim
        holder or an editor; reopening done or cancelled needs edit. expect fails with conflict unless it
        is the current status. done and cancelled end the claim, as does an editor's change."""
        with tool_errors():
            return board.set_status(caller(), id, to, expect=expect)

    return mcp


def create_app(config: Config) -> Starlette:
    board = Board(Database(config.db_path))
    app = build_mcp(board).http_app(path="/mcp")
    app.router.routes.extend(admin.routes)
    app.router.routes.extend(web.routes(config))
    app.state.board = board
    app.state.config = config
    return app
