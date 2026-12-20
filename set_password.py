from __future__ import annotations

import getpass
import os
import sys
from pathlib import Path

ENV_FILE = Path(os.environ.get("ANKI_MCP_ENV_FILE", str(Path(__file__).parent / ".env")))


def main() -> int:
    pw1 = getpass.getpass("New Anki MCP OAuth password: ")
    pw2 = getpass.getpass("Confirm password: ")
    if not pw1 or pw1 != pw2:
        print("Error: passwords did not match or were empty.", file=sys.stderr)
        return 1
    if len(pw1) < 12:
        print("Error: password must be at least 12 characters.", file=sys.stderr)
        return 1
    if "'" in pw1 or "\n" in pw1:
        print("Error: password must not contain a single quote or newline.", file=sys.stderr)
        return 1

    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    updated: list[str] = []
    replaced = False
    for line in lines:
        if line.startswith("ANKI_MCP_PASSWORD=") or line.startswith("ANKI_MCP_PASSWORD_HASH="):
            if not replaced:
                updated.append(f"ANKI_MCP_PASSWORD='{pw1}'")
                replaced = True
        else:
            updated.append(line)
    if not replaced:
        updated.append(f"ANKI_MCP_PASSWORD='{pw1}'")

    ENV_FILE.write_text("\n".join(updated) + "\n", encoding="utf-8")
    os.chmod(ENV_FILE, 0o600)
    print("Updated ANKI_MCP_PASSWORD in", ENV_FILE)
    print("Recreate the container to apply: docker compose up -d")
    return 0


if __name__ == "__main__":
    sys.exit(main())
