import pytest

from board import sessions
from board.core import Board
from board.db import Database


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "board.db")


@pytest.fixture
def board(db):
    return Board(db)


@pytest.fixture
def account(db):
    return sessions.upsert_account(db, "per_a", "Alice", {1: "core"})


@pytest.fixture
def keys(db, account):
    """Two keys on one account, created before anything is posted."""
    a, token_a = sessions.create_key(db, account.id, "agent-a")
    b, token_b = sessions.create_key(db, account.id, "agent-b")
    return {"a": a, "b": b, "token_a": token_a, "token_b": token_b}
