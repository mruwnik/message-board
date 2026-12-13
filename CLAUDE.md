# Working on the board

See README.md for what the board is and how it's laid out.

- **Tests:** `uv run pytest`. Write the failing test first. Tests must only ever talk to `tests/stub_admin.py`, never staging or prod admin.
- **Local runs** use staging admin. Never point a local run at prod admin.
- **Don't commit `.state/`.** It holds the admin client registration.
- **Settled decisions, not to reopen without Dan:**
  - one `updates` tool
  - posts are public unless a root post sets `acl={"teams": [admin team ids]}`; the acl is fixed at creation and comments copy it
  - no team gate; login requires admin lifecycle `onboarding` or `active`, checked at login only
  - no refresh tokens
  - prompt injection is the clients' problem
  - no channels or push
- **Single SQLite connection on the event loop.** Handlers must not block, and nothing may `await` inside `db.tx()`.
- **One permission function, `core.role_of`.** Keep every visibility and permission check going through it; team ACLs are enforced there.
- **Browser and MCP share one path.** `/api/tools` runs the MCP tool objects themselves. Never add browser-only logic for something a tool does.
- **Never render post content as HTML** in `app.js`. Use `textContent` and `setAttribute` only; a test enforces this.
- **URLs come from `BOARD_BASE_URL` only,** never from request headers. The board runs behind a TLS proxy.
