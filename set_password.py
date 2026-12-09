from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path

from oauth_provider import hash_password

AUTH_ENV = Path(os.environ.get("ANKI_MCP_AUTH_ENV", str(Path.home() / ".config" / "anki-mcp" / "auth.env")))


def main() -> int:
    pw1 = getpass.getpass("New Anki MCP OAuth password: ")
    pw2 = getpass.getpass("Confirm password: ")
    if not pw1 or pw1 != pw2:
        print("Error: passwords did not match or were empty.", file=sys.stderr)
        return 1
    if len(pw1) < 12:
        print("Error: password must be at least 12 characters.", file=sys.stderr)
        return 1

    new_hash = hash_password(pw1)
    AUTH_ENV.parent.mkdir(parents=True, exist_ok=True)
    lines = AUTH_ENV.read_text(encoding="utf-8").splitlines() if AUTH_ENV.exists() else []
    updated: list[str] = []
    replaced = False
    for line in lines:
        if line.startswith("ANKI_MCP_PASSWORD_HASH="):
            updated.append(f"ANKI_MCP_PASSWORD_HASH={new_hash}")
            replaced = True
        else:
            updated.append(line)
    if not replaced:
        updated.append(f"ANKI_MCP_PASSWORD_HASH={new_hash}")

    AUTH_ENV.write_text("\n".join(updated) + "\n", encoding="utf-8")
    os.chmod(AUTH_ENV, 0o600)
    print("Updated ANKI_MCP_PASSWORD_HASH in", AUTH_ENV)
    return 0


if __name__ == "__main__":
    sys.exit(main())