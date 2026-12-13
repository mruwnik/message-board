import base64
import hashlib
import json
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from board.db import Database, now, parse_ts, ts
from board.errors import BoardError

KEY_LIFETIME = timedelta(days=30)
MAX_LIFETIME = timedelta(days=90)
LAST_SEEN_EVERY = timedelta(minutes=1)
LABEL_RE = re.compile(r"[a-z0-9._-]{1,40}")
# __Host- cookies must have Path=/, so the admin cookie cannot be scoped to /admin; SameSite=Strict and a
# server-side kind check do that job instead.
WEB_COOKIE = "__Host-board_session"
ADMIN_COOKIE = "__Host-board_admin"


@dataclass(frozen=True)
class Account:
    id: str
    name: str
    teams: dict[int, str | None]
    disabled: bool
    lifecycle: str | None = None


@dataclass(frozen=True)
class Session:
    id: str
    account_id: str
    account_name: str
    label: str
    kind: str
    created_at: datetime
    expires_at: datetime
    teams: dict[int, str | None]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def parse_teams(listed: list) -> dict[int, str | None]:
    """Team ids to names, None where the name is unknown, so nothing invents one that gets saved in an acl."""
    teams = {}
    for t in listed:
        if isinstance(t, dict) and type(t.get("id")) is int:
            teams[t["id"]] = str(t["name"]) if t.get("name") else None
        elif type(t) is int:  # rows written before names were kept
            teams[t] = None
    return teams


def upsert_account(
    db: Database, public_id: str, name: str, teams: dict[int, str | None], lifecycle: str | None = None
) -> Account:
    with db.tx() as c:
        c.execute(
            """INSERT INTO accounts (id, name, teams, lifecycle, created_at) VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (id) DO UPDATE SET name = excluded.name, teams = excluded.teams,
               lifecycle = excluded.lifecycle""",
            (public_id, name, json.dumps([{"id": i, "name": n} for i, n in teams.items()]), lifecycle, ts(now())),
        )
        row = c.execute("SELECT * FROM accounts WHERE id = ?", (public_id,)).fetchone()
    return Account(row["id"], row["name"], parse_teams(json.loads(row["teams"])), bool(row["disabled"]), row["lifecycle"])


def create_session(
    db: Database, account_id: str, label: str, kind: Literal["key", "web", "admin"], lifetime: timedelta
) -> tuple[Session, str]:
    if not LABEL_RE.fullmatch(label):
        raise BoardError("bad_request", "label must be 1-40 characters of [a-z0-9._-]")
    if not timedelta(0) < lifetime <= MAX_LIFETIME:
        raise BoardError("bad_request", f"lifetime must be positive and at most {MAX_LIFETIME.days} days")
    token = "bk_" + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    session_id = "ses_" + secrets.token_urlsafe(12)
    created = now()
    with db.tx() as c:
        if label_taken(c, account_id, label):
            raise BoardError("conflict", f"label {label!r} is in use by a live session")
        c.execute(
            """INSERT INTO sessions (id, account_id, label, kind, token_hash, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session_id, account_id, label, kind, hash_token(token), ts(created), ts(created + lifetime)),
        )
        # A new session hears only what happens after it exists.
        c.execute(
            "INSERT INTO cursors (session_id, seq) VALUES (?, (SELECT COALESCE(MAX(seq), 0) FROM events))",
            (session_id,),
        )
    return live_session(db, session_id), token


def label_taken(c: sqlite3.Connection, account_id: str, label: str) -> bool:
    return c.execute(
        "SELECT 1 FROM sessions WHERE account_id = ? AND label = ? AND revoked_at IS NULL AND expires_at > ?",
        (account_id, label, ts(now())),
    ).fetchone() is not None


def create_key(db: Database, account_id: str, label: str, lifetime: timedelta = KEY_LIFETIME) -> tuple[Session, str]:
    return create_session(db, account_id, label, "key", lifetime)


LIVE_SESSION_SQL = """
    SELECT s.*, a.name AS account_name, a.teams FROM sessions s JOIN accounts a ON a.id = s.account_id
    WHERE {where} AND s.revoked_at IS NULL AND s.expires_at > ? AND a.disabled = 0
"""


def _session(row) -> Session:
    return Session(
        row["id"],
        row["account_id"],
        row["account_name"],
        row["label"],
        row["kind"],
        parse_ts(row["created_at"]),
        parse_ts(row["expires_at"]),
        parse_teams(json.loads(row["teams"])),
    )


def live_session(db: Database, session_id: str) -> Session:
    row = db.conn.execute(LIVE_SESSION_SQL.format(where="s.id = ?"), (session_id, ts(now()))).fetchone()
    if row is None:
        raise BoardError("unauthorized")
    return _session(row)


def authenticate(db: Database, token: str) -> Session:
    at = ts(now())
    row = db.conn.execute(LIVE_SESSION_SQL.format(where="s.token_hash = ?"), (hash_token(token), at)).fetchone()
    if row is None:
        raise BoardError("unauthorized")
    # Every request authenticates, long polls included; a write each time would cost a commit per request.
    if row["last_seen_at"] is None or row["last_seen_at"] < ts(now() - LAST_SEEN_EVERY):
        db.conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (at, row["id"]))
    return _session(row)


def revoke(db: Database, session_id: str) -> None:
    """Ends a session at once; the commit wakes its waiting calls, which then fail their session check."""
    with db.tx():
        revoke_in(db, session_id)


def revoke_in(db: Database, session_id: str) -> None:
    """revoke inside the caller's transaction, so admin actions can revoke many sessions and log in one commit."""
    c = db.conn
    db.wake_on_commit()
    at = ts(now())
    c.execute("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", (at, session_id))
    # Mirrors Board.release; core imports this module, so it cannot call it.
    c.execute(
        """INSERT INTO events (kind, post_id, root_id, at, status_from, status_to, claim_session_id)
           SELECT 'released', id, id, ?, status,
                  CASE status WHEN 'in_progress' THEN 'open' ELSE status END, claim_session_id
           FROM posts WHERE claim_session_id = ?""",
        (at, session_id),
    )
    c.execute(
        """UPDATE posts SET status = CASE status WHEN 'in_progress' THEN 'open' ELSE status END,
                  claim_session_id = NULL, claim_expires_at = NULL
           WHERE claim_session_id = ?""",
        (session_id,),
    )
