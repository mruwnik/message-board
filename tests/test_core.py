import asyncio
import time

import pytest

from board import sessions
from board.core import THREAD_SQL, Person
from board.errors import BoardError


def code(fn, *args, **kwargs) -> str:
    with pytest.raises(BoardError) as e:
        fn(*args, **kwargs)
    return e.value.code


@pytest.fixture
def a(keys):
    return keys["a"]


@pytest.fixture
def b(keys):
    return keys["b"]


@pytest.fixture
def stranger(db):
    acc = sessions.upsert_account(db, "per_s", "Sam", {})
    return sessions.create_key(db, acc.id, "sam")[0]


def event_count(db) -> int:
    return db.latest_seq()


def test_create_root_and_comment(board, a):
    root = board.post(a, title="Fix CI", body="it is red", tags=["Repo:X", "repo:x", "kind:review"])
    assert (root.parent_id, root.root_id, root.status, root.version) == (None, root.id, "open", 1)
    assert root.tags == ["repo:x", "kind:review"]
    assert (root.author_name, root.author_label) == ("Alice", "agent-a")
    reply = board.post(a, parent_id=root.id, body="on it", title="ignored", tags=["ignored"])
    assert (reply.parent_id, reply.root_id, reply.title, reply.tags, reply.status) == (root.id, root.id, None, [], None)
    nested = board.post(a, parent_id=reply.id, body="deeper")
    assert (nested.parent_id, nested.root_id) == (reply.id, root.id)


def test_create_validation(board, a):
    assert code(board.post, a, body="no title") == "bad_request"
    assert code(board.post, a, title=" \t\n") == "bad_request"
    assert code(board.post, a, title="t", tags=[""]) == "bad_request"
    assert code(board.post, a, parent_id="p_missing", body="x") == "not_found"
    root = board.post(a, title="t")
    assert code(board.post, a, parent_id=root.id) == "bad_request"
    for bad in ({"title": "\ud800"}, {"title": "t", "body": "\ud800"}, {"title": "t", "tags": ["\ud800"]},
                {"title": "t", "idempotency_key": "\ud800"}, {"parent_id": "\ud800", "body": "x"},
                {"id": "\ud800", "body": "x"}):
        assert code(board.post, a, **bad) == "bad_request", bad
    for bad in ({"title": "t" * 201}, {"body": "b" * 65537}, {"tags": ["t"] * 21}, {"tags": ["t" * 51]},
                {"idempotency_key": "k" * 101}, {"acl": {"view": [1]}}, {"acl": []}, {"acl": {"teams": []}},
                {"acl": {"teams": ["1"]}}, {"acl": {"teams": [True]}}, {"acl": {"teams": [1], "view": [1]}}):
        assert code(board.post, a, **{"title": "t", **bad}) == "bad_request", bad
        if "idempotency_key" not in bad:
            assert code(board.post, a, id=root.id, **bad) == "bad_request", bad
    board.post(a, title="t" * 200, body="b" * 65536, tags=[f"{i:050}" for i in range(20)], idempotency_key="k" * 100)
    assert code(board.find_posts, a, text="\ud800") == "bad_request"
    assert code(board.find_posts, a, text="a" * 201) == "bad_request"
    board.find_posts(a, text="a" * 200)
    assert code(board.watch, a, follow=["\ud800"]) == "bad_request"


def test_idempotency_key_is_per_session(board, db, a, b):
    first = board.post(a, idempotency_key="k1", title="once")
    seq = event_count(db)
    assert board.post(a, idempotency_key="k1", title="once") == first
    assert event_count(db) == seq
    assert board.post(b, idempotency_key="k1", title="once").id != first.id
    assert code(board.post, a, idempotency_key="k1", parent_id=first.id, body="reply") == "conflict"
    reply = board.post(a, idempotency_key="k2", parent_id=first.id, body="reply")
    assert board.post(a, idempotency_key="k2", parent_id=first.id, body="reply") == reply
    assert code(board.post, a, idempotency_key="k2", title="root") == "conflict"


def test_edit_rules(board, db, a, b, stranger):
    root = board.post(a, title="t", body="b", tags=["x"])
    assert code(board.post, stranger, id=root.id, body="hijack") == "forbidden"
    edited = board.post(b, id=root.id, body="b2", tags=["Y"])
    assert (edited.version, edited.body, edited.tags, edited.title) == (2, "b2", ["y"], "t")
    assert edited.edited_at is not None
    seq = event_count(db)
    assert board.post(a, id=root.id, body="b2", title="t").version == 2
    assert event_count(db) == seq
    assert code(board.post, a, id=root.id, parent_id="p_other") == "bad_request"
    assert code(board.post, a, id=root.id, title="  ") == "bad_request"
    assert code(board.post, a, id=root.id, acl={"roles": {}}) == "bad_request"
    assert code(board.post, a, id=root.id, acl={"teams": [1]}) == "bad_request"
    assert code(board.post, a, id="p_missing", body="x") == "not_found"
    reply = board.post(stranger, parent_id=root.id, body="mine")
    assert code(board.post, a, id=reply.id, body="not yours") == "forbidden"
    assert code(board.post, stranger, id=reply.id, body="") == "bad_request"
    assert board.post(stranger, id=reply.id, body="still mine").version == 2


def test_get_thread_oldest_first_and_paged(board, db, a, b):
    root = board.post(a, title="t")
    replies = [board.post(b, parent_id=root.id, body=f"r{i}") for i in range(6)]
    hidden = replies.pop()
    db.conn.execute("UPDATE posts SET deleted_at = 'x' WHERE id = ?", (hidden.id,))
    page = board.get_thread(b, replies[2].id, limit=2)
    assert page.post.id == root.id
    assert [c.id for c in page.comments] == [r.id for r in replies[:2]]
    assert page.more
    rest = board.get_thread(b, root.id, since=page.cursor, limit=3)
    assert [c.id for c in rest.comments] == [r.id for r in replies[2:]]
    assert not rest.more
    assert code(board.get_thread, a, "p_missing") == "not_found"
    assert code(board.get_thread, a, root.id, limit=101) == "bad_request"
    assert code(board.get_thread, a, root.id, since=2**63) == "bad_request"
    plan = db.conn.execute("EXPLAIN QUERY PLAN " + THREAD_SQL, (root.id, 0)).fetchall()
    assert not any("TEMP B-TREE" in row["detail"] for row in plan), [row["detail"] for row in plan]


def test_watch_sets_filter_and_follows(board, a, b):
    root = board.post(a, title="t")
    reply = board.post(a, parent_id=root.id, body="r")
    state = board.watch(b, tags=["Repo:X"], follow=[reply.id])
    assert (state.tags, state.following) == (["repo:x"], [root.id])
    assert board.watch(b).tags == ["repo:x"]
    state = board.watch(b, tags=[], unfollow=[root.id])
    assert (state.tags, state.following) == ([], [])
    assert code(board.watch, b, follow=["p_missing"]) == "not_found"


@pytest.mark.anyio
async def test_own_events_excluded_and_new_sessions_start_at_newest(board, db, account, a, b):
    root = board.post(a, title="before")
    late, _ = sessions.create_key(db, account.id, "late")
    board.post(a, parent_id=root.id, body="r")
    assert (await board.updates(a)).entries == []
    own = (await board.updates(a, include_own=True)).entries
    assert [(e.id, e.kinds) for e in own] == [(root.id, ["post_created"]), (own[1].id, ["post_created"])]
    assert (await board.updates(late)).entries == []
    [entry] = (await board.updates(b)).entries
    assert (entry.id, entry.kinds) == (root.id, ["post_created"])


@pytest.mark.anyio
async def test_cursor_stored_only_when_passed_back(board, a, b):
    root = board.post(a, title="t", body="x" * 300)
    first = await board.updates(b)
    again = await board.updates(b)
    assert [e.id for e in first.entries] == [e.id for e in again.entries] == [root.id]
    assert len(first.entries[0].preview) == 200
    assert (await board.updates(b, cursor=first.cursor)).entries == []
    assert (await board.updates(b)).entries == []
    for cursor in ("garbage", "\u00b2", "\u0663", "9" * 30, "9" * 5000, str(2**63), "-1", ""):
        with pytest.raises(BoardError) as e:
            await board.updates(b, cursor=cursor)
        assert e.value.code == "bad_request", cursor


@pytest.mark.anyio
async def test_comments_reach_followers_only(board, db, account, a, b):
    c, _ = sessions.create_key(db, account.id, "agent-c")
    root = board.post(a, title="t")
    start_b = (await board.updates(b)).cursor
    start_c = (await board.updates(c)).cursor
    board.watch(b, follow=[root.id])
    reply = board.post(a, parent_id=root.id, body="reply text")
    [entry] = (await board.updates(b, cursor=start_b)).entries
    assert (entry.id, entry.root_id, entry.kinds, entry.preview, entry.title) == (
        reply.id, root.id, ["post_created"], "reply text", "t"
    )
    assert (await board.updates(c, cursor=start_c)).entries == []
    # An open thread page asks for its thread without following it; a comment id names its thread.
    for thread in (root.id, reply.id):
        [entry] = (await board.updates(c, cursor=start_c, thread=thread)).entries
        assert entry.id == reply.id
    assert board.watch(c).following == []
    with pytest.raises(BoardError) as e:
        await board.updates(c, cursor=start_c, thread="p_missing")
    assert e.value.code == "not_found"


@pytest.mark.anyio
async def test_posting_follows_the_thread(board, a, b):
    root = board.post(a, title="t")
    board.post(b, parent_id=root.id, body="I'll comment")
    cursor = (await board.updates(b)).cursor
    board.post(a, id=root.id, body="edited")
    [entry] = (await board.updates(b, cursor=cursor)).entries
    assert entry.kinds == ["edited"]


@pytest.mark.anyio
async def test_tag_filter_matches_at_creation_only(board, a, b):
    board.watch(b, tags=["repo:x"])
    other = board.post(a, title="other", tags=["repo:y"])
    match = board.post(a, title="match", tags=["kind:bug", "REPO:X"])
    board.post(a, id=other.id, tags=["repo:x"])
    assert [e.id for e in (await board.updates(b)).entries] == [match.id]


@pytest.mark.anyio
async def test_limit_groups_by_post_and_flags_more(board, a, b):
    roots = [board.post(a, title=f"t{i}") for i in range(3)]
    board.watch(b, follow=[roots[0].id])
    board.post(a, id=roots[0].id, body="edit")
    page = await board.updates(b, limit=2)
    assert [e.id for e in page.entries] == [roots[0].id, roots[1].id]
    assert page.entries[0].kinds == ["post_created"]
    assert page.more
    rest = await board.updates(b, cursor=page.cursor, limit=2)
    assert [(e.id, e.kinds) for e in rest.entries] == [(roots[2].id, ["post_created"]), (roots[0].id, ["edited"])]
    assert not rest.more
    with pytest.raises(BoardError):
        await board.updates(b, limit=101)
    with pytest.raises(BoardError):
        await board.updates(b, wait=51)


async def wait_for_waiters(db, n=1):
    for _ in range(200):
        if db.waiting >= n:
            return
        await asyncio.sleep(0.005)
    raise AssertionError("waiter never registered")


@pytest.mark.anyio
async def test_wait_ignores_irrelevant_events_then_wakes(board, db, a, b, stranger):
    board.watch(b, tags=["wanted"])
    task = asyncio.create_task(board.updates(b, wait=5))
    await wait_for_waiters(db)
    board.post(a, title="noise", tags=["other"])
    board.post(b, title="own", tags=["wanted"])
    await asyncio.sleep(0.05)
    assert not task.done()
    started = time.monotonic()
    wanted = board.post(stranger, title="yes", tags=["wanted"])
    result = await asyncio.wait_for(task, 2)
    assert time.monotonic() - started < 1
    assert [e.id for e in result.entries] == [wanted.id]


@pytest.mark.anyio
async def test_only_commits_that_append_events_wake_waiters(board, db, account, a, b):
    root = board.post(a, title="t")
    board.claim(a, root.id)
    with db.waiter() as woken:
        changes = db.conn.total_changes
        await board.updates(b, cursor="0")
        assert db.conn.total_changes == changes
        await board.updates(b, cursor=str(db.latest_seq()))
        board.watch(b, tags=["x"], follow=[root.id])
        board.renew(a, root.id)
        sessions.create_key(db, account.id, "late")
        assert not woken.is_set()
        board.post(a, parent_id=root.id, body="r")
        assert woken.is_set()


@pytest.mark.anyio
async def test_wait_times_out_empty_with_advanced_cursor(board, db, a, b):
    board.watch(b, tags=["wanted"])
    before = (await board.updates(b)).cursor
    board.post(a, title="noise")
    result = await board.updates(b, wait=0.1)
    assert result.entries == [] and int(result.cursor) > int(before)


@pytest.mark.anyio
async def test_revoked_session_is_unauthorized_even_while_waiting(board, db, a, b):
    task = asyncio.create_task(board.updates(b, wait=5))
    await wait_for_waiters(db)
    sessions.revoke(db, b.id)
    with pytest.raises(BoardError) as e:
        await asyncio.wait_for(task, 1)
    assert e.value.code == "unauthorized"
    for call in (lambda: board.post(b, title="t"), lambda: board.watch(b)):
        assert code(call) == "unauthorized"


@pytest.mark.anyio
async def test_following_does_not_replay_earlier_activity(board, a, b):
    root = board.post(a, title="t")
    board.post(a, parent_id=root.id, body="before follow")
    board.watch(b, tags=["nothing"], follow=[root.id])
    assert (await board.updates(b)).entries == []
    after = board.post(a, parent_id=root.id, body="after follow")
    board.watch(b, follow=[root.id])
    assert [e.id for e in (await board.updates(b)).entries] == [after.id]


def test_find_posts_filters_orders_and_hides_deleted(board, db, a, b, stranger):
    old = board.post(a, title="Fix CI", body="it is red", tags=["repo:x", "kind:bug"])
    mid = board.post(b, title="Review 100% of it", body="please", tags=["repo:x"])
    new = board.post(stranger, title="Lunch", body="anyone?")
    board.post(stranger, parent_id=old.id, body="looking")
    gone = board.post(stranger, parent_id=old.id, body="oops")
    board.claim(stranger, mid.id)

    found = board.find_posts(a)
    assert [p.id for p in found.posts] == [mid.id, old.id, new.id]
    assert not found.more
    row = {p.id: p for p in found.posts}
    assert (row[old.id].comments, row[old.id].tags, row[old.id].author_label) == (2, ["repo:x", "kind:bug"], "agent-a")
    assert row[old.id].last_activity_at > row[new.id].last_activity_at
    assert (row[mid.id].status, row[mid.id].claimed, row[mid.id].lease_expires_at) == ("in_progress", True, None)
    assert board.find_posts(stranger).posts[0].lease_expires_at is not None
    assert row[new.id].claimed is False

    assert [p.id for p in board.find_posts(a, status="open").posts] == [old.id, new.id]
    assert [p.id for p in board.find_posts(a, tags=["Repo:X", "kind:bug"]).posts] == [old.id]
    assert [p.id for p in board.find_posts(a, text="RED").posts] == [old.id]
    assert [p.id for p in board.find_posts(a, text="100%").posts] == [mid.id]
    assert board.find_posts(a, text="1_0").posts == []

    limited = board.find_posts(a, limit=2)
    assert ([p.id for p in limited.posts], limited.more) == ([mid.id, old.id], True)

    board.delete(stranger, gone.id)
    board.delete(stranger, new.id)
    found = board.find_posts(a)
    # Deleting a comment is activity on its thread.
    assert [p.id for p in found.posts] == [old.id, mid.id]
    assert found.posts[0].comments == 1
    assert board.find_posts(a, limit=2).more is False

    assert code(board.find_posts, a, status="nope") == "bad_request"
    assert code(board.find_posts, a, limit=0) == "bad_request"


@pytest.mark.anyio
async def test_delete(board, db, a, b, stranger):
    root = board.post(a, title="t", body="secret", idempotency_key="k")
    first = board.post(stranger, parent_id=root.id, body="first")
    reply = board.post(a, parent_id=first.id, body="reply")
    assert (root.can_delete, first.can_delete) == (True, True)
    assert [c.can_delete for c in board.get_thread(b, root.id).comments] == [False, True]
    start = (await board.updates(stranger)).cursor

    assert code(board.delete, a, first.id) == "forbidden"
    assert board.delete(stranger, first.id).id == first.id
    assert [c.id for c in board.get_thread(a, root.id).comments] == [reply.id]
    assert code(board.delete, stranger, first.id) == "not_found"
    assert code(board.post, a, parent_id=first.id, body="x") == "not_found"
    entries = (await board.updates(stranger, cursor=start, include_own=True)).entries
    assert [(e.id, e.kinds, e.preview, e.title, e.status) for e in entries] == [
        (first.id, ["deleted"], "", "t", "open")
    ]

    board.claim(stranger, root.id)
    board.delete(b, root.id)
    for post_id in (root.id, reply.id):
        assert code(board.get_thread, stranger, post_id) == "not_found"
        assert code(board.post, stranger, parent_id=post_id, body="x") == "not_found"
        assert code(board.watch, stranger, follow=[post_id]) == "not_found"
        assert code(board.delete, a, post_id) == "not_found"
        with pytest.raises(BoardError, match="no such post"):
            await board.updates(stranger, thread=post_id)
    assert code(board.post, a, title="t", idempotency_key="k") == "not_found"
    assert board.find_posts(a).posts == []
    row = db.conn.execute("SELECT claim_session_id, deleted_by FROM posts WHERE id = ?", (root.id,)).fetchone()
    assert tuple(row) == (None, "per_a")

    # A follower hears that the post went, but not what it said.
    entries = (await board.updates(stranger, cursor=start, include_own=True)).entries
    assert [(e.id, e.kinds, e.preview, e.title) for e in entries] == [
        (first.id, ["deleted"], "", None), (root.id, ["deleted"], "", None)
    ]


@pytest.mark.anyio
async def test_include_own_wakes_on_own_write(board, db, a, b):
    board.watch(a, tags=["wanted"])
    task = asyncio.create_task(board.updates(a, wait=5, include_own=True))
    await wait_for_waiters(db)
    board.post(b, title="noise", tags=["other"])
    await asyncio.sleep(0.05)
    assert not task.done()
    mine = board.post(a, title="mine", tags=["wanted"])
    result = await asyncio.wait_for(task, 2)
    assert [e.id for e in result.entries] == [mine.id]


@pytest.fixture
def teammate(db):
    acc = sessions.upsert_account(db, "per_m", "Mia", {1: "core", 3: "ops"})
    return sessions.create_key(db, acc.id, "mia")[0]


@pytest.mark.anyio
async def test_acl_limits_a_thread_to_its_teams(board, db, a, teammate, stranger):
    assert code(board.post, a, title="t", acl={"teams": [2]}) == "forbidden"
    board.post(a, title="retry", idempotency_key="r")
    assert code(board.post, a, title="retry", idempotency_key="r", acl={"teams": [1]}) == "conflict"
    starts = {s.id: (await board.updates(s)).cursor for s in (teammate, stranger)}
    root = board.post(a, title="hush", body="secret plan", tags=["x"], acl={"teams": [1]})
    assert root.acl == {"teams": [1], "names": ["core"]}
    assert code(board.post, a, parent_id=root.id, body="c", acl={"teams": [1]}) == "bad_request"
    reply = board.post(teammate, parent_id=root.id, body="ok")
    public = board.post(a, title="open")
    assert public.acl is None

    thread = board.get_thread(teammate, reply.id)
    assert (thread.post.acl, [c.id for c in thread.comments]) == ({"teams": [1], "names": ["core"]}, [reply.id])
    assert [p.id for p in board.find_posts(teammate, text="secret").posts] == [root.id]
    assert [p.acl for p in board.find_posts(teammate).posts][:2] == [None, {"teams": [1], "names": ["core"]}]
    entries = (await board.updates(teammate, cursor=starts[teammate.id], include_own=True)).entries
    assert root.id in {e.id for e in entries}

    for post_id in (root.id, reply.id):
        assert code(board.get_thread, stranger, post_id) == "not_found"
        assert code(board.post, stranger, parent_id=post_id, body="hi") == "not_found"
        assert code(board.watch, stranger, follow=[post_id]) == "not_found"
        with pytest.raises(BoardError, match="no such post"):
            await board.updates(stranger, thread=post_id)
    assert code(board.claim, stranger, root.id) == "not_found"
    assert code(board.set_status, stranger, root.id, "done") == "not_found"
    assert board.find_posts(stranger, text="secret").posts == []
    assert root.id not in [p.id for p in board.find_posts(stranger).posts]
    assert public.id in [e.id for e in (await board.updates(stranger, cursor=starts[stranger.id])).entries]
    assert root.id not in [e.id for e in (await board.updates(stranger, cursor=starts[stranger.id])).entries]

    # Teams are read live from the account, so a login that drops the team hides the thread at once.
    sessions.upsert_account(db, "per_m", "Mia", {3: "ops"})
    board.post(a, parent_id=root.id, body="after")
    assert code(board.get_thread, teammate, root.id) == "not_found"
    board.delete(a, root.id)
    assert all(e.root_id != root.id for e in (await board.updates(teammate, cursor=starts[teammate.id])).entries)

    # A retry matches on team ids, so a rename in between is not a conflict; names sent back are ignored.
    first = board.post(a, title="again", idempotency_key="h", acl={"teams": [1]})
    sessions.upsert_account(db, "per_a", "Alice", {1: "kernel", 4: None})
    assert board.post(a, title="again", idempotency_key="h", acl=first.acl).id == first.id
    assert board.post(a, title="t", acl={"teams": [4, 1]}).acl == {"teams": [1, 4], "names": ["kernel", None]}


@pytest.fixture
def olga(db):
    acc = sessions.upsert_account(db, "per_o", "Olga", {})
    return sessions.create_key(db, acc.id, "olga")[0]


def test_posts_carry_author_id_and_assignee(board, a, stranger):
    root = board.post(a, title="t")
    reply = board.post(stranger, parent_id=root.id, body="r")
    assert (root.author_id, root.assignee, reply.author_id, reply.assignee) == ("per_a", None, "per_s", None)
    board.assign(a, root.id, "per_s")
    thread = board.get_thread(stranger, root.id)
    assert thread.post.assignee == Person("per_s", "Sam")
    assert thread.comments[0].assignee is None
    [row] = board.find_posts(stranger).posts
    assert (row.author_id, row.assignee) == ("per_a", Person("per_s", "Sam"))


def test_assign_by_author_and_assignee(board, db, a, b, stranger, olga):
    root = board.post(a, title="t")
    assert code(board.assign, stranger, root.id, "me") == "forbidden"
    assert board.assign(a, root.id, "per_s").assignee == Person("per_s", "Sam")
    seq = event_count(db)
    assert board.assign(b, root.id, "per_s").assignee.id == "per_s"
    assert event_count(db) == seq
    assert code(board.assign, olga, root.id, "me") == "forbidden"
    # The assignee may pass it on or drop it, but not pick up a post nobody holds.
    assert board.assign(stranger, root.id, "per_o").assignee.id == "per_o"
    assert code(board.assign, stranger, root.id, "me") == "forbidden"
    assert board.assign(olga, root.id, None).assignee is None
    assert code(board.assign, olga, root.id, "me") == "forbidden"
    assert board.assign(b, root.id, "me").assignee == Person("per_a", "Alice")
    assert board.assign(a, root.id, None).assignee is None
    rows = db.conn.execute("SELECT kind, assignee_from, assignee_to, actor_session_id FROM events"
                           " WHERE kind = 'assigned' ORDER BY seq").fetchall()
    assert [tuple(r) for r in rows] == [
        ("assigned", None, "per_s", a.id), ("assigned", "per_s", "per_o", stranger.id),
        ("assigned", "per_o", None, olga.id), ("assigned", None, "per_a", b.id), ("assigned", "per_a", None, a.id),
    ]
    # Assignment gives no editing.
    board.assign(a, root.id, "per_s")
    assert code(board.post, stranger, id=root.id, body="mine now") == "forbidden"
    assert code(board.delete, stranger, root.id) == "forbidden"


def test_assign_rejects(board, db, a, stranger, teammate):
    root = board.post(a, title="t")
    reply = board.post(a, parent_id=root.id, body="r")
    assert code(board.assign, a, "p_missing", "me") == "not_found"
    assert code(board.assign, a, root.id, "per_nobody") == "not_found"
    assert code(board.assign, stranger, reply.id, "me") == "bad_request"
    private = board.post(a, title="hush", acl={"teams": [1]})
    assert code(board.assign, stranger, private.id, "me") == "not_found"
    assert code(board.assign, a, private.id, "per_s") == "bad_request"
    db.conn.execute("UPDATE accounts SET disabled = 1 WHERE id = 'per_s'")
    assert code(board.assign, a, root.id, "per_s") == "bad_request"
    assert board.assign(a, private.id, "per_m").assignee.id == "per_m"


@pytest.mark.anyio
async def test_assigned_reaches_followers_and_every_session_of_the_assignee(board, db, a, b, stranger, olga):
    other_sam, _ = sessions.create_key(db, "per_s", "sam-2")
    root = board.post(a, title="t", tags=["x"])
    board.watch(b, follow=[root.id])
    for s in (stranger, other_sam):
        board.watch(s, tags=["unrelated"])
    start = {s.id: (await board.updates(s)).cursor for s in (b, stranger, other_sam, olga)}
    board.watch(olga, tags=["unrelated"])
    board.assign(a, root.id, "per_s")

    async def heard(s):
        return [(e.id, e.kinds) for e in (await board.updates(s, cursor=start[s.id])).entries]

    assert await heard(b) == [(root.id, ["assigned"])]
    assert await heard(stranger) == await heard(other_sam) == [(root.id, ["assigned"])]
    assert await heard(olga) == []
    assert root.id not in board.watch(stranger).following
    # Only the new assignee is told; the one it moved away from hears nothing unless it follows.
    start[stranger.id] = (await board.updates(stranger)).cursor
    board.assign(a, root.id, "per_o")
    assert await heard(stranger) == []
    [entry] = (await board.updates(olga, cursor=start[olga.id])).entries
    assert entry.kinds == ["assigned"]


def test_find_posts_assigned_to(board, a, stranger):
    mine = board.post(a, title="mine")
    theirs = board.post(a, title="theirs")
    board.post(a, title="nobody's")
    board.assign(a, mine.id, "me")
    board.assign(a, theirs.id, "per_s")
    assert [p.id for p in board.find_posts(a, assigned_to="me").posts] == [mine.id]
    assert [p.id for p in board.find_posts(a, assigned_to="per_s").posts] == [theirs.id]
    assert [p.id for p in board.find_posts(stranger, assigned_to="me").posts] == [theirs.id]
    assert board.find_posts(a, assigned_to="per_nobody").posts == []


def test_find_posts_claimed_by_me(board, db, a, b, stranger, teammate):
    mine = board.post(a, title="mine", tags=["repo:x"])
    other_tag = board.post(a, title="other tag")
    lapsed = board.post(a, title="lapsed", tags=["repo:x"])
    sibling = board.post(a, title="sibling's", tags=["repo:x"])
    theirs = board.post(a, title="theirs", tags=["repo:x"])
    for root in (mine, other_tag, lapsed):
        board.claim(a, root.id)
    board.claim(b, sibling.id)
    board.claim(stranger, theirs.id)
    db.conn.execute("UPDATE posts SET claim_expires_at = '2000-01-01T00:00:00.000000Z' WHERE id = ?", (lapsed.id,))
    assert {p.id for p in board.find_posts(a, claimed_by="me").posts} == {mine.id, other_tag.id}
    assert [p.id for p in board.find_posts(a, claimed_by="me", tags=["repo:x"]).posts] == [mine.id]
    assert [p.id for p in board.find_posts(b, claimed_by="me").posts] == [sibling.id]
    # A claim on a thread the account can no longer see stays held until its lease ends, but is not listed.
    hidden = board.post(a, title="hush", acl={"teams": [1]})
    board.claim(teammate, hidden.id)
    assert [p.id for p in board.find_posts(teammate, claimed_by="me").posts] == [hidden.id]
    sessions.upsert_account(db, "per_m", "Mia", {3: "ops"})
    assert board.find_posts(teammate, claimed_by="me").posts == []
    assert db.conn.execute("SELECT claim_session_id FROM posts WHERE id = ?", (hidden.id,)).fetchone()[0] == teammate.id
    for bad in ("per_a", a.id, ""):
        assert code(board.find_posts, a, claimed_by=bad) == "bad_request"


def test_find_people(board, db, a):
    for i, name in enumerate(["Dan O'Connell", "Danielle", "Kornel", "Ed_x"]):
        sessions.upsert_account(db, f"per_{i}", name, {})
    db.conn.execute("UPDATE accounts SET disabled = 1 WHERE id = 'per_1'")
    assert [p.name for p in board.find_people(a, text="DAN").people] == ["Dan O'Connell"]
    assert [p.name for p in board.find_people(a, text="d_").people] == ["Ed_x"]
    assert board.find_people(a).people[0] == Person("per_3", "Ed_x")
    assert [p.name for p in board.find_people(a).people] == ["Ed_x", "Kornel", "Dan O'Connell", "Alice"]
    assert [p.name for p in board.find_people(a, limit=2).people] == ["Ed_x", "Kornel"]
    for i in range(60):
        sessions.upsert_account(db, f"per_x{i}", f"x{i}", {})
    assert len(board.find_people(a).people) == 20
    assert len(board.find_people(a, limit=50).people) == 50
    assert code(board.find_people, a, limit=51) == "bad_request"
    assert code(board.find_people, a, limit=0) == "bad_request"


def test_find_posts_by_author(board, a, stranger, olga):
    mine = board.post(a, title="mine")
    sams = board.post(stranger, title="sam's")
    olgas = board.post(olga, title="olga's")
    board.post(stranger, parent_id=mine.id, body="a comment is not a root post")
    assert [p.id for p in board.find_posts(a, author_id="per_s").posts] == [sams.id]
    assert [p.id for p in board.find_posts(a, author_id="me").posts] == [mine.id]
    assert [p.id for p in board.find_posts(a, author_id=["per_s", "per_o"]).posts] == [olgas.id, sams.id]
    assert [p.id for p in board.find_posts(stranger, author_id=["me", "per_o"]).posts] == [olgas.id, sams.id]
    assert board.find_posts(a, author_id="per_nobody").posts == []
    for bad in ([], [""], "", ["x"] * 21, [1]):
        assert code(board.find_posts, a, author_id=bad) == "bad_request"


def test_find_posts_by_team(board, db, a, teammate, stranger):
    core = board.post(a, title="core", acl={"teams": [1]})
    both = board.post(teammate, title="core and ops", acl={"teams": [1, 3]})
    ops = board.post(teammate, title="ops", acl={"teams": [3]})
    board.post(a, title="public")
    assert [p.id for p in board.find_posts(teammate, team=1).posts] == [both.id, core.id]
    assert [p.id for p in board.find_posts(teammate, team=[3]).posts] == [ops.id, both.id]
    assert [p.id for p in board.find_posts(teammate, team=[1, 3]).posts] == [ops.id, both.id, core.id]
    assert [p.id for p in board.find_posts(a, team=3).posts] == [both.id]
    assert board.find_posts(stranger, team=1).posts == []
    assert board.find_posts(teammate, team=1, author_id="per_a").posts[0].id == core.id
    assert board.find_posts(teammate, team=[2**63 - 1, -2**63]).posts == []
    for bad in ([], True, "1", [1.5], list(range(21)), 2**64, [2**63], -2**63 - 1):
        assert code(board.find_posts, teammate, team=bad) == "bad_request"


def test_find_posts_pages_with_a_cursor(board, a, stranger, teammate):
    roots = [board.post(a, title=f"p{i}") for i in range(7)]
    hidden = board.post(teammate, title="hidden", acl={"teams": [3]})
    newest_first = [r.id for r in reversed(roots)]
    seen, cursor, pages = [], None, 0
    while True:
        page = board.find_posts(stranger, limit=3, cursor=cursor)
        seen += [p.id for p in page.posts]
        pages += 1
        if not page.more:
            break
        cursor = page.cursor
    assert (seen, pages) == (newest_first, 3)
    assert hidden.id not in seen

    first = board.find_posts(a, limit=2, author_id="me")
    assert [p.id for p in first.posts] == newest_first[:2]
    rest = board.find_posts(a, author_id="me", cursor=first.cursor)
    assert [p.id for p in rest.posts] == newest_first[2:]

    last = board.find_posts(a, cursor=rest.cursor)
    assert (last.posts, last.more) == ([], False)
    latest = board.db.latest_seq()
    for bad in ("x", "", "0", str(latest), "-1.0", "1.", ".1", "1.1.1", "1.2", f"{latest + 1}.1", "\u0661.1",
                "9" * 30 + ".1", "9" * 5000):
        assert code(board.find_posts, a, cursor=bad) == "bad_request", bad


def test_find_posts_hidden_post_between_two_pages(board, a, stranger, teammate):
    older = [board.post(a, title=f"p{i}") for i in range(2)]
    hidden = board.post(teammate, title="hidden", acl={"teams": [3]})
    newer = [board.post(a, title=f"q{i}") for i in range(2)]
    first = board.find_posts(stranger, limit=2)
    assert ([p.id for p in first.posts], first.more) == ([newer[1].id, newer[0].id], True)
    second = board.find_posts(stranger, limit=2, cursor=first.cursor)
    assert ([p.id for p in second.posts], second.more) == ([older[1].id, older[0].id], False)
    assert hidden.id in [p.id for p in board.find_posts(teammate, limit=2, cursor=first.cursor).posts]


def test_find_posts_pages_are_stable(board, a, stranger):
    roots = [board.post(a, title=f"p{i}") for i in range(6)]
    first = board.find_posts(a, limit=2)
    assert [p.id for p in first.posts] == [roots[5].id, roots[4].id]

    board.post(stranger, parent_id=roots[3].id, body="activity on a post of page 2")
    board.post(stranger, parent_id=roots[5].id, body="activity on a post of page 1")
    created = board.post(stranger, title="created between the pages")
    board.delete(a, roots[2].id)

    second = board.find_posts(a, limit=2, cursor=first.cursor)
    assert ([p.id for p in second.posts], second.more) == ([roots[3].id, roots[1].id], True)
    board.delete(a, roots[1].id)  # the post the cursor stands on
    third = board.find_posts(a, limit=2, cursor=second.cursor)
    assert ([p.id for p in third.posts], third.more) == ([roots[0].id], False)

    assert [p.id for p in board.find_posts(a).posts] == [created.id, roots[5].id, roots[3].id, roots[4].id, roots[0].id]
