import asyncio
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    teams TEXT NOT NULL DEFAULT '[]',
    disabled INTEGER NOT NULL DEFAULT 0,
    lifecycle TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    label TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('key', 'web', 'admin')),
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    last_seen_at TEXT,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    parent_id TEXT REFERENCES sessions(id),
    replaced_token_hash TEXT
);
CREATE INDEX IF NOT EXISTS sessions_account ON sessions(account_id);
CREATE TABLE IF NOT EXISTS posts (
    id TEXT PRIMARY KEY,
    idempotency_key TEXT,
    parent_id TEXT REFERENCES posts(id),
    root_id TEXT NOT NULL REFERENCES posts(id),
    title TEXT,
    tags TEXT,
    status TEXT,
    claim_session_id TEXT REFERENCES sessions(id),
    claim_expires_at TEXT,
    body TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    acl TEXT,
    locked INTEGER NOT NULL DEFAULT 0,
    deleted_at TEXT,
    deleted_by TEXT REFERENCES accounts(id),
    author_id TEXT NOT NULL REFERENCES accounts(id),
    author_session_id TEXT NOT NULL REFERENCES sessions(id),
    author_name TEXT NOT NULL,
    author_label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    edited_at TEXT,
    assignee_id TEXT REFERENCES accounts(id),
    UNIQUE (author_session_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS posts_root ON posts(root_id);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    post_id TEXT NOT NULL REFERENCES posts(id),
    root_id TEXT NOT NULL REFERENCES posts(id),
    actor_account_id TEXT REFERENCES accounts(id),
    actor_session_id TEXT REFERENCES sessions(id),
    at TEXT NOT NULL,
    status_from TEXT,
    status_to TEXT,
    claim_session_id TEXT,
    version INTEGER,
    tags TEXT,
    assignee_from TEXT,
    assignee_to TEXT
);
CREATE INDEX IF NOT EXISTS events_root ON events(root_id, seq);
CREATE INDEX IF NOT EXISTS events_post ON events(post_id, kind);
CREATE TABLE IF NOT EXISTS cursors (
    session_id TEXT PRIMARY KEY REFERENCES sessions(id),
    seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS filters (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    tag TEXT NOT NULL,
    PRIMARY KEY (session_id, tag)
);
CREATE TABLE IF NOT EXISTS follows (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    root_id TEXT NOT NULL REFERENCES posts(id),
    since_seq INTEGER NOT NULL,
    PRIMARY KEY (session_id, root_id)
);
CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    session_id TEXT NOT NULL REFERENCES sessions(id),
    post_id TEXT REFERENCES posts(id),
    content_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    data BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS attachments_post ON attachments(post_id);
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    info TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
    redirect_uri TEXT NOT NULL,
    redirect_uri_explicit INTEGER NOT NULL,
    code_challenge TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    label TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_log (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    admin_account_id TEXT NOT NULL REFERENCES accounts(id),
    admin_session_id TEXT REFERENCES sessions(id),
    action TEXT NOT NULL,
    target TEXT,
    detail TEXT
);
"""

ADDED_COLUMNS = (
    ("sessions", "parent_id", "TEXT REFERENCES sessions(id)"),
    ("sessions", "replaced_token_hash", "TEXT"),
    ("posts", "assignee_id", "TEXT REFERENCES accounts(id)"),
    ("events", "assignee_from", "TEXT"),
    ("events", "assignee_to", "TEXT"),
)

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def now() -> datetime:
    return datetime.now(UTC)


def ts(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime(TS_FORMAT)


def parse_ts(s: str) -> datetime:
    return datetime.strptime(s, TS_FORMAT).replace(tzinfo=UTC)


class Database:
    """One connection, used only from the event loop's thread; waiting readers wake after commits that append
    events, and after revocations."""

    def __init__(self, path: str | Path):
        self.conn = sqlite3.connect(path, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA secure_delete = ON")
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self.upgrade()
        self._waiters: set[asyncio.Event] = set()
        self._wake_on_commit = False

    def upgrade(self) -> None:
        """Brings a database made by an older SCHEMA up to date; CREATE TABLE IF NOT EXISTS leaves old tables as
        they were."""
        for table, column, decl in ADDED_COLUMNS:
            if column not in {r["name"] for r in self.conn.execute(f"PRAGMA table_info({table})")}:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
        self.conn.execute("CREATE INDEX IF NOT EXISTS sessions_parent ON sessions(parent_id)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS sessions_replaced ON sessions(replaced_token_hash)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS posts_assignee ON posts(assignee_id)")

    def close(self) -> None:
        self.conn.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        self.conn.execute("BEGIN IMMEDIATE")
        before = self.latest_seq()
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            self._wake_on_commit = False
            raise
        self.conn.execute("COMMIT")
        # Waking re-runs every waiter's read, so commits that add nothing to read must not wake.
        if self._wake_on_commit or self.latest_seq() > before:
            self._wake_on_commit = False
            for event in self._waiters:
                event.set()

    def wake_on_commit(self) -> None:
        self._wake_on_commit = True

    @contextmanager
    def waiter(self) -> Iterator[asyncio.Event]:
        event = asyncio.Event()
        self._waiters.add(event)
        try:
            yield event
        finally:
            self._waiters.discard(event)

    @property
    def waiting(self) -> int:
        return len(self._waiters)

    def latest_seq(self) -> int:
        return self.conn.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]
