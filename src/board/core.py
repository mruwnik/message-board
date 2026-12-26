import asyncio
import base64
import binascii
import json
import re
import secrets
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Literal

from board.db import Database, now, parse_ts, ts
from board.errors import BoardError
from board.sessions import Session, live_session, parse_teams

# "assign" is the current assignee's account: it may pass the post on or clear it, and edit nothing.
Role = Literal["view", "comment", "claim", "assign", "edit", "owner"]
ROLES: tuple[Role, ...] = ("view", "comment", "claim", "assign", "edit", "owner")
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_PEOPLE = 50
MAX_WAIT = 50
PREVIEW_CHARS = 200
MAX_SEQ = 2**63 - 1
MAX_KEY_CHARS = 100
MAX_TITLE_CHARS = 200
MAX_BODY_CHARS = 64 * 1024
MAX_TAGS = 20
MAX_TAG_CHARS = 50
MAX_ACL_TEAMS = 20
MAX_FILTER_VALUES = 20
LEASE = timedelta(hours=2)
MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024
MAX_ATTACHMENT_BASE64 = 4 * -(-MAX_ATTACHMENT_BYTES // 3)
MAX_ATTACHMENTS = 10
UNBOUND_TTL = timedelta(hours=24)
# The alt text excludes [ as well as ], so each scan from a "![" stops at the next "[": linear on any input.
ATT_REF = re.compile(r"!\[([^\[\]\n]*)\]\((att_[A-Za-z0-9_-]{16})\)")
STATUSES = ("open", "in_progress", "blocked", "done", "cancelled")
CLOSED = ("done", "cancelled")
DELETE_ROLE: Role = "owner"


def sniff(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


@dataclass(frozen=True)
class Principal:
    """An account judged without a session of its own, such as the target of an assignment."""
    account_id: str
    teams: dict[int, str | None]


def role_of(session: Session | Principal, post: Mapping[str, Any]) -> Role | None:
    """The single permission and visibility rule; None means the post is hidden."""
    if post["deleted_at"] is not None:
        return None
    # No author exception: an author who leaves every team on the post loses it like anyone else.
    if post["acl"] is not None and not session.teams.keys() & json.loads(post["acl"])["teams"]:
        return None
    if post["author_id"] == session.account_id:
        return "owner"
    if post["assignee_id"] == session.account_id:
        return "assign"
    return "claim"


def allows(session: Session, post: Mapping[str, Any], role: Role) -> bool:
    have = role_of(session, post)
    return have is not None and ROLES.index(have) >= ROLES.index(role)


def require(session: Session, post: Mapping[str, Any] | None, role: Role) -> None:
    have = role_of(session, post) if post is not None else None
    if have is None:
        raise BoardError("not_found", "no such post")
    if ROLES.index(have) < ROLES.index(role):
        raise BoardError("forbidden", f"needs {role}")


@dataclass
class Person:
    id: str
    name: str


@dataclass
class Post:
    id: str
    parent_id: str | None
    root_id: str
    title: str | None
    tags: list[str]
    status: str | None
    body: str
    version: int
    author_id: str
    assignee: Person | None
    author_name: str
    author_label: str
    created_at: str
    edited_at: str | None
    seq: int
    claimed: bool | None
    lease_expires_at: str | None
    acl: dict | None
    can_delete: bool


@dataclass
class Deleted:
    id: str
    root_id: str


@dataclass
class Summary:
    id: str
    title: str
    status: str
    tags: list[str]
    author_id: str
    assignee: Person | None
    author_name: str
    author_label: str
    preview: str
    comments: int
    claimed: bool
    lease_expires_at: str | None
    created_at: str
    last_activity_at: str
    acl: dict | None


@dataclass
class Attachment:
    id: str
    content_type: str
    size: int


@dataclass
class File:
    content_type: str
    data: bytes


@dataclass
class People:
    people: list[Person]


@dataclass
class Found:
    posts: list[Summary]
    more: bool
    cursor: str


@dataclass
class Thread:
    post: Post
    comments: list[Post]
    cursor: int
    more: bool


@dataclass
class Watch:
    tags: list[str]
    following: list[str]


@dataclass
class Entry:
    id: str
    root_id: str
    title: str | None
    status: str | None
    author_id: str
    assignee: Person | None
    author_name: str
    author_label: str
    preview: str
    last_seq: int
    kinds: list[str] = field(default_factory=list)


@dataclass
class Status:
    id: str
    status: str
    lease_expires_at: str | None


@dataclass
class Updates:
    entries: list[Entry]
    cursor: str
    more: bool


ASSIGNEE_NAME = "(SELECT a.name FROM accounts a WHERE a.id = p.assignee_id) AS assignee_name"

POST_SQL = f"""
    SELECT p.*, e.seq, {ASSIGNEE_NAME} FROM posts p JOIN events e ON e.post_id = p.id AND e.kind = 'post_created'
"""

# Filtering on e.root_id lets events_root yield rows in seq order, so a page reads only its own rows.
THREAD_SQL = POST_SQL + " WHERE e.root_id = ? AND p.parent_id IS NOT NULL AND e.seq > ? ORDER BY e.seq"

RELEVANT_SQL = f"""
    SELECT e.seq, e.kind, e.post_id, e.root_id, substr(p.body, 1, :preview) AS preview, p.author_id, p.author_name, p.author_label,
           p.deleted_at, p.acl, p.assignee_id, {ASSIGNEE_NAME}, r.title, r.status, r.deleted_at AS root_deleted_at
    FROM events e JOIN posts p ON p.id = e.post_id JOIN posts r ON r.id = e.root_id
    WHERE e.seq > :start AND e.seq <= :latest
      AND (:own OR e.actor_session_id IS NOT :sid)
      AND (
        e.root_id = :thread
        OR EXISTS (SELECT 1 FROM follows f WHERE f.session_id = :sid AND f.root_id = e.root_id AND e.seq > f.since_seq)
        OR (e.kind = 'assigned' AND e.assignee_to = :account)
        OR (e.kind = 'post_created' AND e.post_id = e.root_id AND (
            NOT EXISTS (SELECT 1 FROM filters WHERE session_id = :sid)
            OR EXISTS (SELECT 1 FROM json_each(e.tags) t
                       JOIN filters f ON f.tag = t.value AND f.session_id = :sid)))
      )
    ORDER BY e.seq
"""

# last_seq is the newest activity up to the pass's snapshot: unique per root, and null for later posts, which
# the comparison drops.
FIND_SQL = f"""
    SELECT p.*, {ASSIGNEE_NAME},
           (SELECT COUNT(*) FROM posts c WHERE c.root_id = p.id AND c.parent_id IS NOT NULL
                                           AND c.deleted_at IS NULL) AS comments,
           (SELECT e.at FROM events e WHERE e.root_id = p.id ORDER BY e.seq DESC LIMIT 1) AS last_activity_at,
           (SELECT MAX(e.seq) FROM events e WHERE e.root_id = p.id AND e.seq <= ?) AS last_seq
    FROM posts p WHERE p.parent_id IS NULL AND last_seq < ? {{where}}
    ORDER BY last_seq DESC
"""


def claim_state(session: Session, row: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Whether a live lease is held, and its expiry only for the holder. An expired lease the sweep has not
    reached yet counts as free, as it does for claim."""
    expires = row["claim_expires_at"]
    if row["claim_session_id"] is None or expires <= ts(now()):
        return False, None
    return True, expires if row["claim_session_id"] == session.id else None


def assignee(row: Mapping[str, Any]) -> Person | None:
    return Person(row["assignee_id"], row["assignee_name"]) if row["assignee_id"] else None


def to_post(row: sqlite3.Row, session: Session) -> Post:
    claimed, lease = claim_state(session, row) if row["parent_id"] is None else (None, None)
    return Post(
        id=row["id"],
        parent_id=row["parent_id"],
        root_id=row["root_id"],
        title=row["title"],
        tags=json.loads(row["tags"]) if row["tags"] else [],
        status=row["status"],
        body=row["body"],
        version=row["version"],
        author_id=row["author_id"],
        assignee=assignee(row),
        author_name=row["author_name"],
        author_label=row["author_label"],
        created_at=row["created_at"],
        edited_at=row["edited_at"],
        seq=row["seq"],
        claimed=claimed,
        lease_expires_at=lease,
        acl=json.loads(row["acl"]) if row["acl"] else None,
        can_delete=allows(session, row, DELETE_ROLE),
    )


def check_text(name: str, value: str, max_chars: int) -> str:
    if len(value) > max_chars:
        raise BoardError("bad_request", f"{name} is over {max_chars} characters")
    # SQLite stores UTF-8, which cannot hold a lone surrogate; JSON can carry one.
    try:
        value.encode()
    except UnicodeEncodeError:
        raise BoardError("bad_request", f"{name} is not valid Unicode") from None
    return value


def clean_tags(tags: list[str]) -> list[str]:
    if len(tags) > MAX_TAGS:
        raise BoardError("bad_request", f"at most {MAX_TAGS} tags")
    cleaned = [check_text("tag", t, MAX_TAG_CHARS).strip().lower() for t in tags]
    if not all(cleaned):
        raise BoardError("bad_request", "tags must be non-empty")
    return list(dict.fromkeys(cleaned))


def check_acl(session: Session, acl: Any) -> str:
    if not (isinstance(acl, dict) and acl.keys() - {"names"} == {"teams"} and isinstance(teams := acl["teams"], list)
            and 0 < len(teams) <= MAX_ACL_TEAMS and all(type(t) is int for t in teams)):
        raise BoardError("bad_request", f'acl must be {{"teams": [team ids]}} with 1 to {MAX_ACL_TEAMS} ids')
    if not set(teams) <= session.teams.keys():
        raise BoardError("forbidden", "acl may only name your own teams")
    ids = sorted(set(teams))
    # Names are the author's at post time, so readers outside admin can tell who the thread is for. Names sent
    # in are ignored, so a thread's acl can be copied into a new post.
    return json.dumps({"teams": ids, "names": [session.teams[i] for i in ids]})


def acl_teams(acl: str | None) -> list[int] | None:
    return json.loads(acl)["teams"] if acl else None


def add_follow(c: sqlite3.Connection, session_id: str, root_id: str) -> None:
    # Following starts now: earlier activity on the thread is not replayed, and re-following keeps the start.
    c.execute(
        "INSERT OR IGNORE INTO follows (session_id, root_id, since_seq)"
        " VALUES (?, ?, (SELECT COALESCE(MAX(seq), 0) FROM events))",
        (session_id, root_id),
    )


def check_limit(limit: int | None, most: int = MAX_LIMIT) -> int:
    if limit is None:
        return DEFAULT_LIMIT
    if not 1 <= limit <= most:
        raise BoardError("bad_request", f"limit must be 1 to {most}")
    return limit


def like(text: str) -> str:
    check_text("text", text, MAX_TITLE_CHARS)
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def check_seq(seq: int) -> int:
    if not 0 <= seq <= MAX_SEQ:
        raise BoardError("bad_request", "bad cursor")
    return seq


def one_or_many[T: (int, str)](name: str, value: Any, kind: type[T], check: Callable[[T], T]) -> list[T]:
    values = value if isinstance(value, list) else [value]
    if not 1 <= len(values) <= MAX_FILTER_VALUES or not all(type(v) is kind for v in values):
        raise BoardError("bad_request", f"{name} must be one {kind.__name__} or a list of 1 to {MAX_FILTER_VALUES}")
    if kind is str:
        values = [check_text(name, v, MAX_KEY_CHARS) for v in values]
        if not all(values):
            raise BoardError("bad_request", f"{name} may not be empty")
    # SQLite cannot bind an integer outside 64 bits.
    if kind is int and not all(-MAX_SEQ - 1 <= v <= MAX_SEQ for v in values):
        raise BoardError("bad_request", f"{name} is out of range")
    return [check(v) for v in values]


def parse_cursor(cursor: str) -> int:
    if not (cursor.isascii() and cursor.isdigit() and len(cursor) <= len(str(MAX_SEQ))):
        raise BoardError("bad_request", "bad cursor")
    return check_seq(int(cursor))


def parse_page(cursor: str, latest: int) -> tuple[int, int]:
    """A find_posts cursor, "<snapshot>.<last_seq of the page's last post>"."""
    match = re.fullmatch(r"([0-9]{1,19})\.([0-9]{1,19})", cursor)
    if match is None or not (last := int(match[2])) <= (snapshot := int(match[1])) <= latest:
        raise BoardError("bad_request", "cursor is not one find_posts returned; leave it out to start again")
    return snapshot, last


class Board:
    """Board operations; each takes the calling session and re-checks that it is still live."""

    def __init__(self, db: Database):
        self.db = db

    def load(self, post_id: str) -> sqlite3.Row | None:
        check_text("id", post_id, MAX_KEY_CHARS)
        return self.db.conn.execute(POST_SQL + " WHERE p.id = ?", (post_id,)).fetchone()

    def post(
        self,
        session: Session,
        *,
        id: str | None = None,
        idempotency_key: str | None = None,
        parent_id: str | None = None,
        title: str | None = None,
        body: str | None = None,
        tags: list[str] | None = None,
        acl: Any = None,
    ) -> Post:
        session = live_session(self.db, session.id)
        if idempotency_key is not None:
            check_text("idempotency_key", idempotency_key, MAX_KEY_CHARS)
        if title is not None:
            check_text("title", title, MAX_TITLE_CHARS)
        if body is not None:
            check_text("body", body, MAX_BODY_CHARS)
        if acl is not None:
            if id is not None or parent_id is not None:
                raise BoardError("bad_request", "acl is set only when a root post is created; comments share it")
            acl = check_acl(session, acl)
        if id is None:
            post_id = self._create(session, idempotency_key, parent_id, title, body, tags, acl)
        else:
            post_id = self._edit(session, id, parent_id, title, body, tags)
        return to_post(self.load(post_id), session)

    def _create(self, session, idempotency_key, parent_id, title, body, tags, acl) -> str:
        with self.db.tx() as c:
            if idempotency_key is not None:
                existing = c.execute(
                    "SELECT * FROM posts WHERE author_session_id = ? AND idempotency_key = ?",
                    (session.id, idempotency_key),
                ).fetchone()
                if existing:
                    require(session, existing, "view")
                    if existing["parent_id"] != parent_id or (parent_id is None and acl_teams(existing["acl"]) != acl_teams(acl)):
                        raise BoardError("conflict", f"idempotency_key was used for {existing['id']}")
                    return existing["id"]
            post_id = "p_" + secrets.token_urlsafe(9)
            if parent_id is None:
                if not (title and title.strip()):
                    raise BoardError("bad_request", "a root post needs a title")
                root_id, tags_json, status = post_id, json.dumps(clean_tags(tags or [])), "open"
            else:
                parent = self.load(parent_id)
                require(session, parent, "comment")
                if not body:
                    raise BoardError("bad_request", "a comment needs a body")
                # Copied, not joined: the acl never changes, so every row can be judged on its own.
                root_id, title, tags_json, status, acl = parent["root_id"], None, None, None, parent["acl"]
            at = ts(now())
            c.execute(
                """INSERT INTO posts (id, idempotency_key, parent_id, root_id, title, tags, status, body, acl,
                       author_id, author_session_id, author_name, author_label, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (post_id, idempotency_key, parent_id, root_id, title, tags_json, status, body or "", acl,
                 session.account_id, session.id, session.account_name, session.label, at),
            )
            self._bind(c, session, post_id, body)
            self._event(c, session, "post_created", post_id, root_id, at, version=1, tags=tags_json)
            add_follow(c, session.id, root_id)
        return post_id

    def _edit(self, session, post_id, parent_id, title, body, tags) -> str:
        with self.db.tx() as c:
            row = self.load(post_id)
            require(session, row, "edit")
            if parent_id is not None and parent_id != row["parent_id"]:
                raise BoardError("bad_request", "parent_id never changes")
            if row["locked"]:
                raise BoardError("forbidden", "post is locked")
            if body == "" and row["parent_id"] is not None:
                raise BoardError("bad_request", "a comment needs a body")
            changes: dict[str, Any] = {}
            if body is not None and body != row["body"]:
                changes["body"] = body
                self._bind(c, session, post_id, body)
            if row["parent_id"] is None:
                if title is not None and title != row["title"]:
                    if not title.strip():
                        raise BoardError("bad_request", "a root post needs a title")
                    changes["title"] = title
                if tags is not None and (new_tags := json.dumps(clean_tags(tags))) != row["tags"]:
                    changes["tags"] = new_tags
            if not changes:
                return post_id
            at = ts(now())
            sets = ", ".join(f"{k} = ?" for k in changes)
            c.execute(
                f"UPDATE posts SET {sets}, version = version + 1, edited_at = ? WHERE id = ?",
                (*changes.values(), at, post_id),
            )
            self._event(c, session, "edited", post_id, row["root_id"], at, version=row["version"] + 1)
        return post_id

    def delete(self, session: Session, id: str) -> Deleted:
        """Soft delete. A root takes its whole thread with it and ends any claim; a comment goes alone."""
        session = live_session(self.db, session.id)
        with self.db.tx() as c:
            row = self.load(id)
            require(session, row, DELETE_ROLE)
            at = ts(now())
            # Every comment is marked too, so each row can still be judged on its own.
            c.execute(
                "UPDATE posts SET deleted_at = ?, deleted_by = ?, claim_session_id = NULL, claim_expires_at = NULL"
                " WHERE (id = ? OR root_id = ?) AND deleted_at IS NULL",
                (at, session.account_id, row["id"], row["id"] if row["parent_id"] is None else None),
            )
            self._event(c, session, "deleted", row["id"], row["root_id"], at, version=row["version"])
        return Deleted(row["id"], row["root_id"])

    def _bind(self, c: sqlite3.Connection, session: Session, post_id: str, body: str | None) -> None:
        ids = list(dict.fromkeys(m[2] for m in ATT_REF.finditer(body or "")))
        if len(ids) > MAX_ATTACHMENTS:
            raise BoardError("bad_request", f"a post may show at most {MAX_ATTACHMENTS} images")
        for att_id in ids:
            row = c.execute("SELECT account_id, post_id FROM attachments WHERE id = ?", (att_id,)).fetchone()
            if row is None or row["account_id"] != session.account_id:
                raise BoardError("bad_request", f"{att_id} is not an upload of yours")
            if row["post_id"] not in (None, post_id):
                raise BoardError("bad_request", f"{att_id} is already in another post; upload it again")
        c.executemany("UPDATE attachments SET post_id = ? WHERE id = ?", [(post_id, i) for i in ids])
        # An image edited out stops being served, and the per-post cap holds across edits.
        c.execute(
            f"DELETE FROM attachments WHERE post_id = ? AND id NOT IN ({', '.join('?' * len(ids))})",
            (post_id, *ids),
        )

    def _event(self, c: sqlite3.Connection, session: Session | None, kind: str, post_id: str, root_id: str,
               at: str, **facts: Any) -> None:
        cols = ", ".join(facts)
        c.execute(
            f"""INSERT INTO events (kind, post_id, root_id, actor_account_id, actor_session_id, at, {cols})
                VALUES (?, ?, ?, ?, ?, ?, {", ".join("?" * len(facts))})""",
            (kind, post_id, root_id, session and session.account_id, session and session.id, at, *facts.values()),
        )

    def _root(self, session: Session, id: str, role: Role) -> sqlite3.Row:
        row = self.load(id)
        require(session, row, role)
        if row["parent_id"] is not None:
            raise BoardError("bad_request", "claims, status and assignment are on root posts; use root_id")
        return row

    def _expire(self, c: sqlite3.Connection, at: str, post_id: str | None = None) -> None:
        """The only place a lease ends by time: the sweep, and every claim operation before it looks."""
        rows = c.execute(
            "SELECT id, status, claim_session_id FROM posts WHERE claim_session_id IS NOT NULL"
            " AND claim_expires_at <= ? AND (? IS NULL OR id = ?)",
            (at, post_id, post_id),
        ).fetchall()
        for r in rows:
            to = "open" if r["status"] == "in_progress" else r["status"]
            c.execute("UPDATE posts SET status = ?, claim_session_id = NULL, claim_expires_at = NULL WHERE id = ?",
                      (to, r["id"]))
            self._event(c, None, "lease_expired", r["id"], r["id"], at,
                        status_from=r["status"], status_to=to, claim_session_id=r["claim_session_id"])

    def _held(self, session: Session, id: str) -> tuple[sqlite3.Row, str]:
        row = self._root(session, id, "claim")
        at = ts(now())
        if row["claim_session_id"] != session.id:
            raise BoardError("conflict", "you do not hold the claim")
        if row["claim_expires_at"] <= at:
            raise BoardError("conflict", "your lease has expired")
        return row, at

    def claim(self, session: Session, id: str) -> Status:
        session = live_session(self.db, session.id)
        with self.db.tx() as c:
            row = self._root(session, id, "claim")
            at = now()
            self._expire(c, ts(at), row["id"])
            row = self.load(row["id"])
            if row["claim_session_id"] is not None:
                raise BoardError("conflict", f"claimed until {row['claim_expires_at']}")
            if row["status"] in CLOSED:
                raise BoardError("conflict", f"post is {row['status']}")
            expires = ts(at + LEASE)
            c.execute("UPDATE posts SET status = 'in_progress', claim_session_id = ?, claim_expires_at = ? WHERE id = ?",
                      (session.id, expires, row["id"]))
            self._event(c, session, "claimed", row["id"], row["id"], ts(at),
                        status_from=row["status"], status_to="in_progress", claim_session_id=session.id)
            add_follow(c, session.id, row["id"])
        return Status(row["id"], "in_progress", expires)

    def renew(self, session: Session, id: str) -> Status:
        session = live_session(self.db, session.id)
        with self.db.tx() as c:
            row, at = self._held(session, id)
            expires = ts(parse_ts(at) + LEASE)
            c.execute("UPDATE posts SET claim_expires_at = ? WHERE id = ?", (expires, row["id"]))
        return Status(row["id"], row["status"], expires)

    def release(self, session: Session, id: str) -> Status:
        session = live_session(self.db, session.id)
        with self.db.tx() as c:
            row, at = self._held(session, id)
            to = "open" if row["status"] == "in_progress" else row["status"]
            c.execute("UPDATE posts SET status = ?, claim_session_id = NULL, claim_expires_at = NULL WHERE id = ?",
                      (to, row["id"]))
            self._event(c, session, "released", row["id"], row["id"], at,
                        status_from=row["status"], status_to=to, claim_session_id=session.id)
        return Status(row["id"], to, None)

    def set_status(self, session: Session, id: str, to: str, expect: str | None = None) -> Status:
        session = live_session(self.db, session.id)
        if to not in STATUSES or expect not in (None, *STATUSES):
            raise BoardError("bad_request", f"status must be one of {', '.join(STATUSES)}")
        with self.db.tx() as c:
            row = self._root(session, id, "view")
            editor = ROLES.index(role_of(session, row)) >= ROLES.index("edit")
            at = ts(now())
            if row["claim_session_id"] == session.id and row["claim_expires_at"] > at:
                require(session, row, "claim")
            elif editor:
                self._expire(c, at, row["id"])
                row = self.load(row["id"])
            elif row["claim_session_id"] == session.id:
                raise BoardError("conflict", "your lease has expired")
            else:
                raise BoardError("forbidden", "needs edit, or the claim")
            if expect is not None and expect != row["status"]:
                raise BoardError("conflict", f"status is {row['status']}")
            if row["status"] in CLOSED and to != row["status"] and not editor:
                raise BoardError("forbidden", "reopening needs edit")
            holder = row["claim_session_id"]
            if to == row["status"]:
                return Status(row["id"], to, row["claim_expires_at"] if holder == session.id else None)
            keep = holder == session.id and to not in CLOSED
            self._event(c, session, "status_changed", row["id"], row["id"], at,
                        status_from=row["status"], status_to=to)
            if holder is not None and not keep:
                self._event(c, session, "released", row["id"], row["id"], at,
                            status_from=to, status_to=to, claim_session_id=holder)
            c.execute(
                "UPDATE posts SET status = ?, claim_session_id = ?, claim_expires_at = ? WHERE id = ?",
                (to, holder if keep else None, row["claim_expires_at"] if keep else None, row["id"]),
            )
        return Status(row["id"], to, row["claim_expires_at"] if keep else None)

    def assign(self, session: Session, id: str, to: str | None) -> Post:
        """to is an account id, "me" or None to clear. Assigning it to an account other than the claim
        holder's ends the claim, even if it was unassigned."""
        session = live_session(self.db, session.id)
        with self.db.tx() as c:
            row = self._root(session, id, "view")
            if not allows(session, row, "assign"):
                raise BoardError("forbidden", "only the author, an editor or the current assignee can change the assignee")
            target = session.account_id if to == "me" else to
            if target is not None:
                check_text("to", target, MAX_KEY_CHARS)
                account = c.execute("SELECT * FROM accounts WHERE id = ?", (target,)).fetchone()
                if account is None:
                    raise BoardError("not_found", "no such account")
                if account["disabled"]:
                    raise BoardError("bad_request", "that account is disabled")
                if role_of(Principal(target, parse_teams(json.loads(account["teams"]))), row) is None:
                    raise BoardError("bad_request", "that account cannot see this post")
            if target != row["assignee_id"]:
                at = ts(now())
                self._expire(c, at, row["id"])
                row = self.load(row["id"])
                c.execute("UPDATE posts SET assignee_id = ? WHERE id = ?", (target, row["id"]))
                self._event(c, session, "assigned", row["id"], row["id"], at,
                            assignee_from=row["assignee_id"], assignee_to=target)
                holder = row["claim_session_id"]
                if holder is not None and target is not None and target != c.execute(
                        "SELECT account_id FROM sessions WHERE id = ?", (holder,)).fetchone()[0]:
                    to_status = "open" if row["status"] == "in_progress" else row["status"]
                    c.execute("UPDATE posts SET status = ?, claim_session_id = NULL, claim_expires_at = NULL"
                              " WHERE id = ?", (to_status, row["id"]))
                    self._event(c, session, "released", row["id"], row["id"], at,
                                status_from=row["status"], status_to=to_status, claim_session_id=holder)
        return to_post(self.load(row["id"]), session)

    def find_people(self, session: Session, text: str | None = None, limit: int | None = None) -> People:
        """Accounts that have logged in and are not disabled, newest first; text is a case-insensitive substring
        of the name."""
        live_session(self.db, session.id)
        limit = check_limit(limit, MAX_PEOPLE)
        where, args = ("AND name LIKE ? ESCAPE '\\'", [like(text)]) if text else ("", [])
        rows = self.db.conn.execute(
            f"SELECT id, name FROM accounts WHERE disabled = 0 {where} ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (*args, limit),
        )
        return People([Person(r["id"], r["name"]) for r in rows])

    def upload(self, session: Session, data_base64: str, content_type: str) -> Attachment:
        session = live_session(self.db, session.id)
        too_big = BoardError("bad_request", f"an image is at most {MAX_ATTACHMENT_BYTES // 2**20} MB")
        # GNU base64 wraps its output at 76 columns by default.
        data_base64 = re.sub(r"[ \t\n\r\f\v]", "", data_base64)
        if len(data_base64) > MAX_ATTACHMENT_BASE64:
            raise too_big
        try:
            data = base64.b64decode(data_base64, validate=True)
        except (binascii.Error, ValueError):
            raise BoardError("bad_request", "data_base64 is not base64") from None
        if len(data) > MAX_ATTACHMENT_BYTES:
            raise too_big
        # Judged by the bytes alone: the claimed type only has to agree.
        kind = sniff(data)
        if kind is None:
            raise BoardError("bad_request", "only PNG, JPEG, GIF and WebP images")
        if kind != content_type:
            raise BoardError("bad_request", f"the data is {kind}, not the content_type given")
        att_id = "att_" + secrets.token_urlsafe(12)
        with self.db.tx() as c:
            c.execute(
                """INSERT INTO attachments (id, account_id, session_id, content_type, size, data, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (att_id, session.account_id, session.id, kind, len(data), data, ts(now())),
            )
        return Attachment(att_id, kind, len(data))

    def get_file(self, session: Session, id: str) -> File:
        """Visible to the uploader's account until a post references it, then exactly when that post is."""
        session = live_session(self.db, session.id)
        check_text("id", id, MAX_KEY_CHARS)
        row = self.db.conn.execute("SELECT account_id, post_id FROM attachments WHERE id = ?", (id,)).fetchone()
        if row is None:
            visible = False
        elif row["post_id"] is None:
            visible = row["account_id"] == session.account_id
        else:
            post = self.load(row["post_id"])
            # As in get_thread, a comment is hidden along with its root.
            visible = role_of(session, post) is not None and role_of(session, self.load(post["root_id"])) is not None
        if not visible:
            raise BoardError("not_found", "no such file")
        found = self.db.conn.execute("SELECT content_type, data FROM attachments WHERE id = ?", (id,)).fetchone()
        return File(found["content_type"], found["data"])

    def get_thread(self, session: Session, id: str, since: int | None = None, limit: int | None = None) -> Thread:
        session = live_session(self.db, session.id)
        limit = check_limit(limit)
        since = check_seq(since or 0)
        row = self.load(id)
        require(session, row, "view")
        root = self.load(row["root_id"])
        require(session, root, "view")
        # No SQL LIMIT: hidden comments are skipped here, and the loop stops reading once the page is full.
        rows = self.db.conn.execute(THREAD_SQL, (root["id"], since))
        comments: list[Post] = []
        more = False
        for r in rows:
            if role_of(session, r) is None:
                continue
            if len(comments) == limit:
                more = True
                break
            comments.append(to_post(r, session))
        return Thread(to_post(root, session), comments, comments[-1].seq if comments else since, more)

    def find_posts(
        self,
        session: Session,
        status: str | None = None,
        tags: list[str] | None = None,
        text: str | None = None,
        limit: int | None = None,
        assigned_to: str | None = None,
        claimed_by: str | None = None,
        author_id: str | list[str] | None = None,
        team: int | list[int] | None = None,
        cursor: str | None = None,
    ) -> Found:
        """Root posts, newest activity first. Every given tag must match; text is a case-insensitive substring
        of the title or body; assigned_to is an account id or "me"; claimed_by="me" keeps this session's live
        claims; author_id and team match any of the given values. Pages follow the order at the first one."""
        session = live_session(self.db, session.id)
        limit = check_limit(limit)
        latest = self.db.latest_seq()
        snapshot, before = (latest, latest + 1) if cursor is None else parse_page(cursor, latest)
        where, args = [], [snapshot, before]
        if status is not None:
            if status not in STATUSES:
                raise BoardError("bad_request", f"status must be one of {', '.join(STATUSES)}")
            where.append("p.status = ?")
            args.append(status)
        for tag in clean_tags(tags or []):
            where.append("EXISTS (SELECT 1 FROM json_each(p.tags) WHERE value = ?)")
            args.append(tag)
        if assigned_to is not None:
            where.append("p.assignee_id = ?")
            args.append(session.account_id if assigned_to == "me" else check_text("assigned_to", assigned_to, MAX_KEY_CHARS))
        if claimed_by is not None:
            if claimed_by != "me":
                raise BoardError("bad_request", 'claimed_by must be "me"')
            where.append("p.claim_session_id = ? AND p.claim_expires_at > ?")
            args += [session.id, ts(now())]
        if author_id is not None:
            ids = one_or_many("author_id", author_id, str, lambda v: session.account_id if v == "me" else v)
            where.append(f"p.author_id IN ({', '.join('?' * len(ids))})")
            args += ids
        if team is not None:
            teams = one_or_many("team", team, int, lambda v: v)
            where.append(f"EXISTS (SELECT 1 FROM json_each(p.acl, '$.teams') WHERE value IN ({', '.join('?' * len(teams))}))")
            args += teams
        if text:
            pattern = like(text)
            where.append("(p.title LIKE ? ESCAPE '\\' OR p.body LIKE ? ESCAPE '\\')")
            args += [pattern, pattern]
        rows = self.db.conn.execute(FIND_SQL.format(where="".join(f" AND {w}" for w in where)), args)
        found: list[Summary] = []
        last_seq = 0
        for r in rows:
            if role_of(session, r) is None:
                continue
            if len(found) == limit:
                return Found(found, True, f"{snapshot}.{last_seq}")
            last_seq = r["last_seq"]
            claimed, lease = claim_state(session, r)
            found.append(Summary(
                id=r["id"], title=r["title"], status=r["status"], tags=json.loads(r["tags"]),
                author_id=r["author_id"], assignee=assignee(r), author_name=r["author_name"], author_label=r["author_label"], preview=r["body"][:PREVIEW_CHARS],
                comments=r["comments"], claimed=claimed, lease_expires_at=lease,
                created_at=r["created_at"], last_activity_at=r["last_activity_at"],
                acl=json.loads(r["acl"]) if r["acl"] else None,
            ))
        return Found(found, False, f"{snapshot}.{last_seq}")

    def watch(
        self,
        session: Session,
        tags: list[str] | None = None,
        follow: list[str] | None = None,
        unfollow: list[str] | None = None,
    ) -> Watch:
        session = live_session(self.db, session.id)
        with self.db.tx() as c:
            if tags is not None:
                c.execute("DELETE FROM filters WHERE session_id = ?", (session.id,))
                c.executemany(
                    "INSERT INTO filters (session_id, tag) VALUES (?, ?)",
                    [(session.id, t) for t in clean_tags(tags)],
                )
            for post_id in follow or []:
                row = self.load(post_id)
                require(session, row, "view")
                add_follow(c, session.id, row["root_id"])
            for post_id in unfollow or []:
                row = self.load(post_id)
                c.execute(
                    "DELETE FROM follows WHERE session_id = ? AND root_id = ?",
                    (session.id, row["root_id"] if row else post_id),
                )
            return Watch(
                [r[0] for r in c.execute("SELECT tag FROM filters WHERE session_id = ? ORDER BY tag", (session.id,))],
                [r[0] for r in c.execute("SELECT root_id FROM follows WHERE session_id = ? ORDER BY root_id",
                                         (session.id,))],
            )

    async def updates(
        self, session: Session, cursor: str | None = None, wait: float = 0, limit: int | None = None,
        include_own: bool = False, thread: str | None = None,
    ) -> Updates:
        session = live_session(self.db, session.id)
        limit = check_limit(limit)
        if thread is not None:
            row = self.load(thread)
            require(session, row, "view")
            thread = row["root_id"]
        if not 0 <= wait <= MAX_WAIT:
            raise BoardError("bad_request", f"wait must be 0 to {MAX_WAIT} seconds")
        if cursor is None:
            start = self.db.conn.execute("SELECT seq FROM cursors WHERE session_id = ?", (session.id,)).fetchone()[0]
        else:
            start = parse_cursor(cursor)
            stored = self.db.conn.execute("SELECT seq FROM cursors WHERE session_id = ?", (session.id,)).fetchone()[0]
            if (advanced := min(start, self.db.latest_seq())) > stored:
                with self.db.tx() as c:
                    c.execute("UPDATE cursors SET seq = ? WHERE session_id = ?", (advanced, session.id))
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait
        with self.db.waiter() as woken:
            while True:
                # Cleared before reading, so a commit after the read still wakes us.
                woken.clear()
                result = self._read(session.id, start, limit, include_own, thread)
                remaining = deadline - loop.time()
                if result.entries or remaining <= 0:
                    return result
                start = int(result.cursor)
                try:
                    await asyncio.wait_for(woken.wait(), remaining)
                except TimeoutError:
                    pass

    def _read(self, session_id: str, start: int, limit: int, include_own: bool, thread: str | None) -> Updates:
        session = live_session(self.db, session_id)
        latest = self.db.latest_seq()
        rows = self.db.conn.execute(RELEVANT_SQL, {"start": start, "latest": latest, "sid": session.id, "own": include_own,
                                                     "thread": thread, "preview": PREVIEW_CHARS,
                                                     "account": session.account_id})
        entries: dict[str, Entry] = {}
        cursor, more = latest, False
        for r in rows:
            entry = entries.get(r["post_id"])
            gone = r["deleted_at"] is not None
            root_gone = r["root_deleted_at"] is not None
            if entry is None:
                # A deleted post's own deletion is still news to those who could see it.
                if role_of(session, dict(r, deleted_at=None) if r["kind"] == "deleted" else r) is None:
                    continue
                if len(entries) == limit:
                    cursor, more = r["seq"] - 1, True
                    break
                entry = entries[r["post_id"]] = Entry(
                    id=r["post_id"],
                    root_id=r["root_id"],
                    title=None if root_gone else r["title"],
                    status=None if root_gone else r["status"],
                    author_id=r["author_id"],
                    assignee=None if gone else assignee(r),
                    author_name=r["author_name"],
                    author_label=r["author_label"],
                    preview="" if gone else r["preview"],
                    last_seq=r["seq"],
                )
            if r["kind"] not in entry.kinds:
                entry.kinds.append(r["kind"])
            entry.last_seq = r["seq"]
        return Updates(list(entries.values()), str(cursor), more)

    def sweep(self) -> None:
        """Run once a minute by the server."""
        with self.db.tx() as c:
            self._expire(c, ts(now()))
            c.execute("DELETE FROM attachments WHERE post_id IS NULL AND created_at <= ?", (ts(now() - UNBOUND_TTL),))
