import base64
import hashlib
import sqlite3
from datetime import timedelta

import pytest

from board import sessions
from board.core import Board
from board.db import Database
from board.errors import BoardError


def test_key_format_and_only_hash_stored(db, account):
    session, token = sessions.create_key(db, account.id, "agent-x")
    assert token.startswith("bk_")
    assert len(base64.urlsafe_b64decode(token[3:] + "=")) == 32
    assert token not in session.id
    rows = db.conn.execute("SELECT token_hash FROM sessions WHERE id = ?", (session.id,)).fetchall()
    assert rows[0][0] == hashlib.sha256(token.encode()).hexdigest()
    assert sessions.authenticate(db, token) == session


@pytest.mark.parametrize("label", ["", "a" * 41, "Upper", "has space", "slash/no"])
def test_bad_labels_rejected(db, account, label):
    with pytest.raises(BoardError) as e:
        sessions.create_key(db, account.id, label)
    assert e.value.code == "bad_request"


def test_label_unique_among_live_sessions_only(db, account):
    first, _ = sessions.create_key(db, account.id, "dup")
    with pytest.raises(BoardError) as e:
        sessions.create_key(db, account.id, "dup")
    assert e.value.code == "conflict"
    sessions.revoke(db, first.id)
    sessions.create_key(db, account.id, "dup")
    other = sessions.upsert_account(db, "per_b", "Bob", {})
    sessions.create_key(db, other.id, "dup")


def test_lifetime_defaults_to_30_days_and_is_capped(db, account):
    s, _ = sessions.create_key(db, account.id, "life")
    assert timedelta(days=29, hours=23) < s.expires_at - s.created_at <= timedelta(days=30)
    with pytest.raises(BoardError):
        sessions.create_key(db, account.id, "long", lifetime=sessions.MAX_LIFETIME + timedelta(days=1))


def test_revoked_expired_and_disabled_are_unauthorized(db, account):
    revoked, t1 = sessions.create_key(db, account.id, "r")
    expired, t2 = sessions.create_key(db, account.id, "e")
    sessions.revoke(db, revoked.id)
    db.conn.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00.000000Z' WHERE id = ?", (expired.id,))
    for token in (t1, t2, "bk_nonsense", "nope"):
        with pytest.raises(BoardError) as e:
            sessions.authenticate(db, token)
        assert e.value.code == "unauthorized"

    live, t3 = sessions.create_key(db, account.id, "l")
    sessions.authenticate(db, t3)
    db.conn.execute("UPDATE accounts SET disabled = 1 WHERE id = ?", (account.id,))
    with pytest.raises(BoardError):
        sessions.authenticate(db, t3)


def test_authenticate_updates_last_seen(db, account):
    s, token = sessions.create_key(db, account.id, "seen")
    db.conn.execute("UPDATE sessions SET last_seen_at = NULL WHERE id = ?", (s.id,))
    sessions.authenticate(db, token)
    (seen,) = db.conn.execute("SELECT last_seen_at FROM sessions WHERE id = ?", (s.id,)).fetchone()
    assert seen is not None
    changes = db.conn.total_changes
    sessions.authenticate(db, token)
    assert db.conn.total_changes == changes


def test_upsert_account_refreshes_name_and_teams(db):
    sessions.upsert_account(db, "per_z", "Old", {7: "x"})
    acc = sessions.upsert_account(db, "per_z", "New", {8: "y", 9: "z"})
    assert (acc.name, acc.teams, acc.disabled) == ("New", {8: "y", 9: "z"}, False)


def test_teams_stored_as_bare_ids_still_count(db):
    sessions.upsert_account(db, "per_y", "Yan", {})
    db.conn.execute("""UPDATE accounts SET teams = '[99, {"id": 7}, {"id": 8, "name": "x"}, {"name": "y"}]'
                       WHERE id = 'per_y'""")
    key, _ = sessions.create_key(db, "per_y", "yan")
    assert key.teams == {99: None, 7: None, 8: "x"}


def test_an_old_database_is_upgraded(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript("""
        CREATE TABLE accounts (id TEXT PRIMARY KEY, name TEXT NOT NULL, teams TEXT NOT NULL DEFAULT '[]',
            disabled INTEGER NOT NULL DEFAULT 0, lifecycle TEXT, created_at TEXT NOT NULL);
        CREATE TABLE sessions (id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id),
            label TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('key', 'web', 'admin')),
            token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, last_seen_at TEXT,
            expires_at TEXT NOT NULL, revoked_at TEXT);
        CREATE TABLE posts (id TEXT PRIMARY KEY, idempotency_key TEXT, parent_id TEXT, root_id TEXT NOT NULL,
            title TEXT, tags TEXT, status TEXT, claim_session_id TEXT, claim_expires_at TEXT, body TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1, acl TEXT, locked INTEGER NOT NULL DEFAULT 0, deleted_at TEXT,
            deleted_by TEXT, author_id TEXT NOT NULL, author_session_id TEXT NOT NULL, author_name TEXT NOT NULL,
            author_label TEXT NOT NULL, created_at TEXT NOT NULL, edited_at TEXT);
        CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, post_id TEXT NOT NULL,
            root_id TEXT NOT NULL, actor_account_id TEXT, actor_session_id TEXT, at TEXT NOT NULL,
            status_from TEXT, status_to TEXT, claim_session_id TEXT, version INTEGER, tags TEXT);
        INSERT INTO accounts VALUES ('per_old', 'Old', '[]', 0, 'active', '2026-01-01T00:00:00.000000Z');
        INSERT INTO sessions VALUES ('ses_old', 'per_old', 'old', 'key', 'h', '2026-01-01T00:00:00.000000Z',
            NULL, '2099-01-01T00:00:00.000000Z', NULL);
        INSERT INTO posts (id, root_id, title, tags, status, body, author_id, author_session_id, author_name,
            author_label, created_at) VALUES ('p_old', 'p_old', 'Old', '[]', 'open', '', 'per_old', 'ses_old', 'Old',
            'old', '2026-01-01T00:00:00.000000Z');
        INSERT INTO events (kind, post_id, root_id, at, version) VALUES ('post_created', 'p_old', 'p_old',
            '2026-01-01T00:00:00.000000Z', 1);
    """)
    old.close()
    for _ in range(2):
        db = Database(path)
        assert "parent_id" in {r["name"] for r in db.conn.execute("PRAGMA table_info(sessions)")}
        assert "sessions_parent" in {r["name"] for r in db.conn.execute("PRAGMA index_list(sessions)")}
        session = sessions.live_session(db, "ses_old")
        assert session.parent_id is None
        board = Board(db)
        assert board.get_thread(session, "p_old").post.assignee is None
        assert board.assign(session, "p_old", "me").assignee.id == "per_old"
        board.assign(session, "p_old", None)
        db.close()
