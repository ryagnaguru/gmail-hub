"""gmail-hub [setup [--hosted] | add <alias> | list | remove <alias> | serve | pair | keygen]
No arguments: run the local MCP server (stdio)."""
from __future__ import annotations

import sys

from cryptography.fernet import Fernet

from . import store


def add(alias: str) -> None:
    from google_auth_oauthlib.flow import InstalledAppFlow

    store.check_alias(alias)
    if not store.client_file().exists():
        sys.exit(f"Missing {store.client_file()}. Save a Google OAuth 'Desktop app' client JSON there (see README).")
    flow = InstalledAppFlow.from_client_secrets_file(str(store.client_file()), store.SCOPES)
    creds = flow.run_local_server(port=0, prompt="consent select_account", access_type="offline")
    print(f"Added '{alias}' -> {store.add(alias, creds)}")


def main() -> None:
    args = sys.argv[1:]
    match args:
        case []:
            from .server import build_server

            build_server().run(show_banner=False)
        case ["setup"] | ["setup", "--hosted"]:
            from .wizard import run

            run(hosted="--hosted" in args)
        case ["add", alias]:
            add(alias)
        case ["list"]:
            for alias in store.aliases():
                print(f"{alias}\t{store.load(alias)['email']}")
            if not store.aliases():
                print("(no accounts yet)")
        case ["remove", alias]:
            found = store.remove(alias)
            print(f"Removed '{alias}' (also revoke access at myaccount.google.com/permissions)"
                  if found else f"No account '{alias}'")
        case ["serve"]:
            from .hosted import serve

            serve()
        case ["pair"]:
            from .hosted import open_pairing

            open_pairing()
            print("Pairing open for 10 minutes: connect your MCP client now.")
        case ["keygen"]:
            print(Fernet.generate_key().decode())
        case _:
            sys.exit(__doc__)
