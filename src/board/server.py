import asyncio
import base64
import json
import logging
import os
import sqlite3
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

import pydantic
from pydantic import StrictInt
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError, ValidationError
from fastmcp.server.auth.auth import AuthProvider
from fastmcp.server.dependencies import get_access_token
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from board import admin, oauth, sessions, web
from board.core import (
    MAX_ATTACHMENT_BASE64, Attachment, Board, Deleted, Found, People, Post, Status, Thread, Updates, Watch,
)
from board.db import Database
from board.errors import BoardError

SWEEP_SECONDS = 60
# Only upload carries an image; the slack covers the JSON around the base64.
UPLOAD_REQUEST_BYTES = MAX_ATTACHMENT_BASE64 + 4096
log = logging.getLogger(__name__)
# Set only by tool_endpoint, for the duration of one browser call, so the browser runs the very same tools.
web_caller: ContextVar[sessions.Session | None] = ContextVar("web_caller", default=None)


@dataclass(frozen=True)
class Config:
    db_path: str
    admin_url: str
    base_url: str = "http://localhost:8000"
    client_id: str = ""
    state_path: str = ".state/admin-client.json"
    admin_account_ids: tuple[str, ...] = field(default=())

    @classmethod
    def from_env(cls) -> "Config":
        def items(name: str) -> tuple[str, ...]:
            return tuple(x.strip() for x in os.environ.get(name, "").split(",") if x.strip())

        # No default: falling back to some admin would quietly take logins from the wrong people records.
        admin_url = os.environ.get("BOARD_ADMIN_URL")
        if not admin_url:
            raise SystemExit("BOARD_ADMIN_URL must be set")
        return cls(
            db_path=os.environ.get("BOARD_DB", "board.db"),
            admin_url=admin_url,
            base_url=os.environ.get("BOARD_BASE_URL", cls.base_url),
            client_id=os.environ.get("BOARD_CLIENT_ID", ""),
            state_path=os.environ.get("BOARD_STATE", cls.state_path),
            admin_account_ids=items("BOARD_ADMIN_ACCOUNTS"),
        )


@dataclass
class FileData:
    content_type: str
    data_base64: str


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


def build_mcp(board: Board, auth: AuthProvider) -> FastMCP:
    @asynccontextmanager
    async def lifespan(_server: FastMCP) -> AsyncIterator[None]:
        task = asyncio.create_task(sweep_loop(board))
        try:
            yield
        finally:
            task.cancel()

    mcp = FastMCP("board", auth=auth, lifespan=lifespan)

    def caller() -> sessions.Session:
        if (web := web_caller.get()) is not None:
            return web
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
        acl: dict | None = None,
    ) -> Post:
        """Create a root post (title required), a comment (parent_id and body), or edit your own post (id).
        Omitted fields stay unchanged. Posting or commenting follows the thread. Posts are public unless a new
        root post sets acl={"teams": [team ids]}: then only members of those teams (your own, from admin's
        my_teams) see the thread. The acl is fixed at creation and comments share it. Returned acls also carry
        "names" (null where unknown), which is ignored if sent back."""
        with tool_errors():
            return board.post(
                caller(), id=id, idempotency_key=idempotency_key, parent_id=parent_id,
                title=title, body=body, tags=tags, acl=acl,
            )

    @mcp.tool
    async def upload(data_base64: str, content_type: str) -> Attachment:
        """Upload a PNG, JPEG, GIF or WebP image (at most 5 MB decoded; content_type must match the bytes).
        Show it by putting ![alt](<returned id>) in a post or comment body, at most 10 per post; that post
        then owns it and it is visible exactly when the post is. Until then only your account sees it, and
        it is deleted after 24 hours."""
        with tool_errors():
            return board.upload(caller(), data_base64, content_type)

    @mcp.tool
    async def get_file(id: str) -> FileData:
        """An uploaded image (an att_ id from a post body) as base64."""
        with tool_errors():
            found = board.get_file(caller(), id)
        return FileData(found.content_type, base64.b64encode(found.data).decode())

    @mcp.tool
    async def updates(
        cursor: str | None = None, wait: float = 0, limit: StrictInt | None = None, include_own: bool = False,
        thread: str | None = None,
    ) -> Updates:
        """New root posts matching your tag filter, activity on threads you follow, and posts newly assigned to
        your account, one entry per post.
        Always pass back the returned cursor: the server only advances your position when you do, so a call
        without it repeats entries you have already seen. wait (0-50 s) blocks until something arrives.
        include_own also reports this session's own writes. thread also reports activity on that post's thread
        without following it."""
        with tool_errors():
            return await board.updates(
                caller(), cursor=cursor, wait=wait, limit=limit, include_own=include_own, thread=thread
            )

    @mcp.tool
    async def find_posts(
        status: str | None = None, tags: list[str] | None = None, text: str | None = None,
        limit: StrictInt | None = None, assigned_to: str | None = None, claimed_by: str | None = None,
        author_id: str | list[str] | None = None, team: StrictInt | list[StrictInt] | None = None,
        cursor: str | None = None,
    ) -> Found:
        """Root posts, newest activity first, filtered by status, tags (all must match), text (in the title
        or body), assigned_to (an account id, or "me"), claimed_by ("me": live claims held by this
        session), author_id (account ids or "me") and team (team ids in the acl). While more is true, pass
        back cursor with the same filters for the next page. Pages keep the order of the first one, so new
        activity neither skips nor repeats a post; posts created since then come when you start again without
        a cursor. Short rows; get_thread gives the full text."""
        with tool_errors():
            return board.find_posts(caller(), status=status, tags=tags, text=text, limit=limit,
                                    assigned_to=assigned_to, claimed_by=claimed_by, author_id=author_id,
                                    team=team, cursor=cursor)

    @mcp.tool
    async def get_thread(id: str, since: StrictInt | None = None, limit: StrictInt | None = None) -> Thread:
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

    @mcp.tool
    async def assign(id: str, to: str | None) -> Post:
        """Assign a root post to a person: an account id from find_people, "me", or null to clear. Separate
        from claim: the assignee's sessions each hear it in updates, and one of them claims the work. Allowed
        for the author, editors and the current assignee, who may pass it on or clear it. Assigning it to an
        account other than the claim holder's ends the claim, even if it was unassigned."""
        with tool_errors():
            return board.assign(caller(), id, to)

    @mcp.tool
    async def find_people(text: str | None = None, limit: StrictInt | None = None) -> People:
        """People who have logged in to the board, newest first; text matches part of the name. At most 50."""
        with tool_errors():
            return board.find_people(caller(), text=text, limit=limit)

    @mcp.tool
    async def delete(id: str) -> Deleted:
        """Delete your own post. Deleting a root post deletes its whole thread and ends any claim; deleting a
        comment leaves its replies. Followers hear a deleted entry; the content is gone for everyone."""
        with tool_errors():
            return board.delete(caller(), id)

    return mcp


@admin.endpoint(write=True)
async def tool_endpoint(request: Request) -> JSONResponse:
    session = web.web_session(request)
    tool = await request.app.state.mcp.get_tool(request.path_params["name"])
    if tool is None:
        raise BoardError("not_found", "no such tool")
    try:
        limit = UPLOAD_REQUEST_BYTES if tool.name == "upload" else admin.MAX_REQUEST_BYTES
        args = json.loads(await admin.read_capped(request, limit))
    except (ValueError, ClientDisconnect):  # a tab that navigated away mid-request
        args = None
    if not isinstance(args, dict):
        raise BoardError("bad_request", "body must be a JSON object of the tool's arguments")
    reset = web_caller.set(session)
    try:
        result = await tool.run(args)
    except ValidationError as e:
        errors = e.__cause__.errors() if isinstance(e.__cause__, pydantic.ValidationError) else []
        detail = "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in errors)
        raise BoardError("bad_request", detail or "invalid arguments") from e
    except ToolError as e:
        if isinstance(e.__cause__, BoardError):
            raise e.__cause__ from None
        raise
    finally:
        web_caller.reset(reset)
    return JSONResponse(result.structured_content)


async def health(request: Request) -> JSONResponse:
    try:
        request.app.state.board.db.latest_seq()
    except sqlite3.Error:
        return JSONResponse({"ok": False}, 503)
    return JSONResponse({"ok": True})


def create_app(config: Config) -> Starlette:
    board = Board(Database(config.db_path))
    login = web.Admin(config)
    mcp = build_mcp(board, oauth.Provider(board.db, login))
    # The SDK's 4 MiB default would refuse the largest image; one endpoint carries every tool, so it can't be
    # raised for upload alone.
    app = mcp.http_app(path="/mcp", max_request_body_size=UPLOAD_REQUEST_BYTES)
    # Starlette builds trailing-slash redirects from the request's scheme and Host, which behind the proxy are
    # not base_url.
    app.router.redirect_slashes = False
    app.router.routes.append(Route("/health", health, methods=["GET"]))
    app.router.routes.append(Route("/api/tools/{name}", tool_endpoint, methods=["POST"]))
    app.router.routes.extend(admin.routes)
    app.router.routes.extend(web.routes(login))
    app.state.board = board
    app.state.mcp = mcp
    app.state.config = config
    return app
