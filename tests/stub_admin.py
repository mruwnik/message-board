"""A local stand-in for admin: fastmcp's in-memory OAuth (auto-approves) plus my_profile and my_teams."""

import os
import sys

from fastmcp import FastMCP
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from mcp.server.auth.provider import RegistrationError
from mcp.server.auth.settings import ClientRegistrationOptions

PORT = int(sys.argv[1])
CALLS_FILE = os.environ["STUB_CALLS_FILE"]



class Provider(InMemoryOAuthProvider):
    async def verify_token(self, token: str):
        # Like admin with a GitHub login it has no person record for: the token is issued, then refused.
        return None if os.environ.get("STUB_UNKNOWN_PERSON") else await super().verify_token(token)

    async def register_client(self, client_info):
        # Like admin before its redirect allowlist names the board's callback.
        if os.environ.get("STUB_REFUSE_REGISTRATION"):
            raise RegistrationError("invalid_redirect_uri", "redirect_uri is not in the allowlist")
        await super().register_client(client_info)


mcp = FastMCP(
    "stub-admin",
    auth=Provider(
        base_url=f"http://localhost:{PORT}",
        client_registration_options=ClientRegistrationOptions(enabled=True),
    ),
)


def count_call(name: str) -> None:
    with open(CALLS_FILE, "a") as f:
        f.write(name + "\n")


@mcp.tool
async def my_profile() -> dict:
    count_call("my_profile")
    if os.environ.get("STUB_NO_PROFILE"):
        return {"error": "no profile for this login"}
    return {
        "public_id": "per_stub123",
        "github_name": "stub-gh",
        "preferred_name": "Stub Person",
        "email": "stub@example.com",
        "mobile": "+000",
        **({"lifecycle": os.environ.get("STUB_LIFECYCLE", "active")} if os.environ.get("STUB_LIFECYCLE") != "" else {}),
    }


@mcp.tool
async def my_teams() -> dict:
    count_call("my_teams")
    return {"count": 2, "teams": [{"id": 1, "name": "core"}, {"id": 2, "name": "agents"}]}


mcp.run(transport="http", host="localhost", port=PORT, log_level="warning")
