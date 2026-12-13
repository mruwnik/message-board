from datetime import timedelta

import pytest
from fastmcp import Client

from board import sessions
from board.db import now as real_now
from board.db import parse_ts
from board.errors import BoardError
from board.server import Config, create_app
from test_acceptance import Remote, serve


def code(fn, *args, **kwargs) -> str:
    with pytest.raises(BoardError) as e:
        fn(*args, **kwargs)
    return e.value.code


class Clock:
    def __init__(self):
        self.at = real_now()

    def __call__(self):
        return self.at

    def advance(self, **kw):
        self.at += timedelta(**kw)


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr("board.core.now", c)
    monkeypatch.setattr("board.sessions.now", c)
    return c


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


@pytest.fixture
def other(db):
    """A second non-editor of the stranger's posts, on its own account."""
    acc = sessions.upsert_account(db, "per_o", "Olga", {})
    return sessions.create_key(db, acc.id, "olga")[0]


def events(db, post_id):
    return [
        (r["kind"], r["status_from"], r["status_to"], r["claim_session_id"], r["actor_session_id"])
        for r in db.conn.execute("SELECT * FROM events WHERE post_id = ? AND kind != 'post_created' ORDER BY seq",
                                 (post_id,))
    ]


def claim_row(db, post_id):
    r = db.conn.execute("SELECT status, claim_session_id, claim_expires_at FROM posts WHERE id = ?",
                        (post_id,)).fetchone()
    return tuple(r)


def test_claim_sets_in_progress_with_two_hour_lease(board, db, clock, a, stranger):
    root = board.post(stranger, title="t")
    state = board.claim(a, root.id)
    assert (state.id, state.status) == (root.id, "in_progress")
    assert parse_ts(state.lease_expires_at) == clock.at + timedelta(hours=2)
    assert claim_row(db, root.id) == ("in_progress", a.id, state.lease_expires_at)
    assert events(db, root.id) == [("claimed", "open", "in_progress", a.id, a.id)]
    assert root.id in board.watch(a).following
    mine, theirs = board.get_thread(a, root.id).post, board.get_thread(stranger, root.id).post
    assert (mine.claimed, mine.lease_expires_at) == (True, state.lease_expires_at)
    assert (theirs.claimed, theirs.lease_expires_at) == (True, None)
    clock.advance(hours=2)
    assert board.get_thread(a, root.id).post.claimed is False


def test_claim_needs_no_live_claim(board, db, clock, a, b, stranger):
    root = board.post(stranger, title="t")
    board.claim(a, root.id)
    assert code(board.claim, a, root.id) == "conflict"
    assert code(board.claim, b, root.id) == "conflict"
    clock.advance(hours=2)
    state = board.claim(b, root.id)
    assert state.status == "in_progress"
    assert claim_row(db, root.id)[1] == b.id
    assert [e[0] for e in events(db, root.id)] == ["claimed", "lease_expired", "claimed"]


def test_comments_and_missing_posts(board, a, stranger):
    root = board.post(stranger, title="t")
    reply = board.post(stranger, parent_id=root.id, body="r")
    assert code(board.claim, a, reply.id) == "bad_request"
    assert code(board.set_status, stranger, reply.id, "done") == "bad_request"
    assert code(board.claim, a, "p_missing") == "not_found"


def test_renew_and_release_only_by_live_holder(board, db, clock, a, b, stranger):
    root = board.post(stranger, title="t")
    board.claim(a, root.id)
    assert code(board.renew, b, root.id) == "conflict"
    assert code(board.release, b, root.id) == "conflict"
    clock.advance(hours=1)
    assert parse_ts(board.renew(a, root.id).lease_expires_at) == clock.at + timedelta(hours=2)
    clock.advance(hours=1, minutes=59)
    state = board.release(a, root.id)
    assert (state.status, state.lease_expires_at) == ("open", None)
    assert claim_row(db, root.id) == ("open", None, None)
    assert events(db, root.id)[-1] == ("released", "in_progress", "open", a.id, a.id)
    assert code(board.release, a, root.id) == "conflict"


def test_holder_calls_fail_once_expired_even_before_sweep(board, db, clock, a, stranger):
    root = board.post(stranger, title="t")
    board.claim(a, root.id)
    clock.advance(hours=2)
    for call in (board.renew, board.release):
        assert code(call, a, root.id) == "conflict"
    assert code(board.set_status, a, root.id, "blocked") == "conflict"
    assert claim_row(db, root.id)[1] == a.id


def test_status_moves(board, db, clock, a, b, stranger, other):
    root = board.post(stranger, title="t")
    assert code(board.set_status, a, root.id, "blocked") == "forbidden"
    assert code(board.set_status, stranger, root.id, "nonsense") == "bad_request"
    assert board.set_status(stranger, root.id, "blocked").status == "blocked"
    assert code(board.set_status, stranger, root.id, "open", expect="open") == "conflict"
    assert board.set_status(stranger, root.id, "done", expect="blocked").status == "done"
    assert code(board.claim, a, root.id) == "conflict"
    seq = db.latest_seq()
    assert board.set_status(stranger, root.id, "done").status == "done"
    assert db.latest_seq() == seq
    board.claim(a, board.set_status(stranger, root.id, "open").id)
    assert code(board.set_status, other, root.id, "blocked") == "forbidden"
    assert board.set_status(a, root.id, "blocked").lease_expires_at is not None
    state = board.set_status(a, root.id, "done")
    assert (state.status, state.lease_expires_at) == ("done", None)
    assert code(board.set_status, a, root.id, "open") == "forbidden"
    assert claim_row(db, root.id) == ("done", None, None)
    assert [e[:3] for e in events(db, root.id)] == [
        ("status_changed", "open", "blocked"),
        ("status_changed", "blocked", "done"),
        ("status_changed", "done", "open"),
        ("claimed", "open", "in_progress"),
        ("status_changed", "in_progress", "blocked"),
        ("status_changed", "blocked", "done"),
        ("released", "done", "done"),
    ]


def test_editor_status_change_clears_claim_but_holder_keeps_own(board, db, clock, a, b, stranger):
    root = board.post(stranger, title="t")
    board.claim(a, root.id)
    state = board.set_status(stranger, root.id, "blocked")
    assert (state.status, state.lease_expires_at) == ("blocked", None)
    assert claim_row(db, root.id) == ("blocked", None, None)
    assert events(db, root.id)[-2:] == [
        ("status_changed", "in_progress", "blocked", None, stranger.id),
        ("released", "blocked", "blocked", a.id, stranger.id),
    ]
    own = board.post(a, title="mine")
    board.claim(a, own.id)
    assert board.set_status(b, own.id, "in_progress").lease_expires_at is None
    assert claim_row(db, own.id)[1] == a.id
    assert board.set_status(a, own.id, "blocked").lease_expires_at is not None
    assert board.set_status(b, own.id, "in_progress").lease_expires_at is None
    assert claim_row(db, own.id) == ("in_progress", None, None)
    board.claim(a, own.id)
    clock.advance(hours=2)
    assert board.set_status(a, own.id, "done").status == "done"
    assert [e[0] for e in events(db, own.id)][-2:] == ["lease_expired", "status_changed"]


def test_lock_does_not_stop_claims(board, db, a, stranger):
    root = board.post(stranger, title="t")
    db.conn.execute("UPDATE posts SET locked = 1 WHERE id = ?", (root.id,))
    board.claim(a, root.id)
    board.set_status(a, root.id, "blocked")


def test_sweep_expires_leases(board, db, clock, a, stranger):
    one, two, three = (board.post(stranger, title=t) for t in "123")
    for p in (one, two, three):
        board.claim(a, p.id)
    board.set_status(a, two.id, "blocked")
    clock.advance(minutes=30)
    board.renew(a, three.id)
    clock.advance(hours=1, minutes=30)
    board.sweep()
    assert claim_row(db, one.id) == ("open", None, None)
    assert claim_row(db, two.id) == ("blocked", None, None)
    assert claim_row(db, three.id)[:2] == ("in_progress", a.id)
    assert events(db, one.id)[-1] == ("lease_expired", "in_progress", "open", a.id, None)
    assert events(db, two.id)[-1] == ("lease_expired", "blocked", "blocked", a.id, None)
    actor = db.conn.execute("SELECT actor_account_id FROM events WHERE kind = 'lease_expired'").fetchone()[0]
    assert actor is None
    seq = db.latest_seq()
    board.sweep()
    assert db.latest_seq() == seq


def test_revoke_releases_claims(board, db, clock, a, b, stranger):
    one, two = board.post(stranger, title="1"), board.post(stranger, title="2")
    board.claim(a, one.id)
    board.claim(a, two.id)
    board.set_status(a, two.id, "blocked")
    sessions.revoke(db, a.id)
    assert claim_row(db, one.id) == ("open", None, None)
    assert claim_row(db, two.id) == ("blocked", None, None)
    assert events(db, one.id)[-1] == ("released", "in_progress", "open", a.id, None)
    assert board.claim(b, one.id).status == "in_progress"


@pytest.mark.anyio
async def test_followers_hear_claims_and_status_not_their_own(board, db, clock, a, b, stranger, other):
    root = board.post(stranger, title="t")
    board.watch(b, follow=[root.id])
    start = {s.id: (await board.updates(s)).cursor for s in (a, b, stranger, other)}

    async def heard(s):
        result = await board.updates(s, cursor=start[s.id])
        start[s.id] = result.cursor
        return [(e.id, e.kinds, e.status) for e in result.entries]

    board.claim(a, root.id)
    assert await heard(a) == []
    assert await heard(b) == [(root.id, ["claimed"], "in_progress")]
    assert await heard(stranger) == [(root.id, ["claimed"], "in_progress")]
    assert await heard(other) == []
    board.set_status(stranger, root.id, "blocked")
    assert await heard(a) == [(root.id, ["status_changed", "released"], "blocked")]
    assert await heard(stranger) == []
    board.claim(a, root.id)
    clock.advance(hours=2)
    board.sweep()
    assert await heard(a) == [(root.id, ["lease_expired"], "open")]
    assert await heard(b) == [(root.id, ["status_changed", "released", "claimed", "lease_expired"], "open")]


@pytest.mark.anyio
async def test_claim_tools_over_http(tmp_path):
    app = create_app(Config(db_path=str(tmp_path / "board.db"), admin_url="http://127.0.0.1:1"))
    db = app.state.board.db
    account = sessions.upsert_account(db, "per_a", "Alice", {1: "core"})
    other = sessions.upsert_account(db, "per_b", "Bob", {1: "core"})
    _, token_a = sessions.create_key(db, account.id, "agent-a")
    _, token_b = sessions.create_key(db, other.id, "agent-b")
    async with serve(app) as url:
        async with Client(url, auth=token_a) as client_a, Client(url, auth=token_b) as client_b:
            tools = {t.name: t for t in await client_a.list_tools()}
            assert {"claim", "release", "renew", "set_status"} <= set(tools)
            assert all(t.output_schema for t in tools.values())
            a, b = Remote(client_a), Remote(client_b)
            root = await a.call("post", title="t")
            claimed = await b.call("claim", id=root["id"])
            assert claimed["status"] == "in_progress" and claimed["lease_expires_at"]
            assert (await b.call("renew", id=root["id"]))["lease_expires_at"] >= claimed["lease_expires_at"]
            assert (await b.call("set_status", id=root["id"], to="blocked", expect="in_progress"))["status"] == "blocked"
            with pytest.raises(BoardError) as e:
                await a.call("set_status", id=root["id"], to="done", expect="open")
            assert e.value.code == "conflict"
            assert (await b.call("release", id=root["id"]))["lease_expires_at"] is None
            assert (await a.call("set_status", id=root["id"], to="done"))["status"] == "done"


@pytest.mark.anyio
async def test_assignment_and_claims(board, db, clock, a, b, stranger, other):
    root = board.post(stranger, title="t")
    board.assign(stranger, root.id, "per_a")
    board.claim(a, root.id)
    # Within the holder's account the claim stays.
    board.assign(stranger, root.id, "per_a")
    board.assign(b, root.id, None)
    assert claim_row(db, root.id)[:2] == ("in_progress", a.id)
    board.assign(stranger, root.id, "per_a")
    cursor = (await board.updates(a)).cursor
    board.assign(stranger, root.id, "per_o")
    assert claim_row(db, root.id) == ("open", None, None)
    assert [(e.id, e.kinds) for e in (await board.updates(a, cursor=cursor)).entries] == [
        (root.id, ["assigned", "released"])]
    assert events(db, root.id)[-2:] == [
        ("assigned", None, None, None, stranger.id),
        ("released", "in_progress", "open", a.id, stranger.id),
    ]
    board.claim(other, root.id)
    board.release(other, root.id)
    assert board.get_thread(a, root.id).post.assignee.id == "per_o"
    board.claim(other, root.id)
    clock.advance(hours=2)
    board.sweep()
    post = board.get_thread(a, root.id).post
    assert (post.status, post.assignee.id) == ("open", "per_o")
    # Assigning an unassigned post to anyone but the holder's account ends the claim too.
    loose = board.post(stranger, title="u")
    board.claim(a, loose.id)
    board.assign(stranger, loose.id, "per_o")
    assert claim_row(db, loose.id) == ("open", None, None)
    assert events(db, loose.id)[-1] == ("released", "in_progress", "open", a.id, stranger.id)
