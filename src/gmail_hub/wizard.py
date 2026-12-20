"""`gmail-hub setup`: does everything that can be automated, and walks through the rest."""
from __future__ import annotations

import getpass
import json
import os
import shutil
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from cryptography.fernet import Fernet

from . import store

CONSOLE_STEPS = [
    ("Create a project (any name).", "https://console.cloud.google.com/projectcreate"),
    ("Press Enable for the Gmail API.", "https://console.cloud.google.com/apis/library/gmail.googleapis.com"),
    ("Set up the consent screen: External, then add your addresses as test users.",
     "https://console.cloud.google.com/auth/overview"),
    ("Create client -> Desktop app -> Download JSON.", "https://console.cloud.google.com/auth/clients"),
]


def ask(question: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    return input(f"{question}{suffix}: ").strip() or default


def yes(question: str) -> bool:
    return ask(f"{question} (y/n)", "y").lower().startswith("y")


def client_kind(path: Path) -> str | None:
    try:
        data = json.loads(path.read_text())
        return next((k for k in ("installed", "web") if k in data), None)
    except (OSError, ValueError, TypeError):
        return None


def newest_download(since: float, folder: Path | None = None) -> Path | None:
    folder = folder or Path.home() / "Downloads"
    found = [p for p in folder.glob("client_secret*.json")
             if p.stat().st_mtime >= since and client_kind(p) == "installed"]
    return max(found, key=lambda p: p.stat().st_mtime, default=None)


def install_client(source: Path) -> None:
    if client_kind(source) != "installed":
        raise ValueError("that is not a 'Desktop app' OAuth client file")
    target = store.home() / "credentials.json"
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(source.read_bytes())


def google_client() -> None:
    if client_kind(store.client_file()) == "installed":
        print("Google client file: found")
        return
    print("\nGoogle needs you to create your own free OAuth client, once. About 5 minutes.")
    started = time.time()
    for number, (text, url) in enumerate(CONSOLE_STEPS, 1):
        print(f"\n  {number}. {text}\n     {url}")
        webbrowser.open(url)
        if number < len(CONSOLE_STEPS):
            input("     Press Enter when done...")
    while True:
        typed = input("\nPress Enter once downloaded (or paste the file's path): ").strip().strip("'\"")
        source = Path(typed).expanduser() if typed else newest_download(started - 3600)
        if source is None:
            print("No new client_secret*.json in Downloads yet.")
            continue
        try:
            if not typed and not yes(f"Use {source.name}?"):
                continue
            install_client(source)
            return
        except (OSError, ValueError) as e:
            print(e)


def accounts() -> None:
    from .cli import add

    while True:
        have = store.aliases()
        if have:
            print(f"\nLinked so far: {', '.join(have)}")
        if have:
            alias = ask("Short name for another account (blank to finish)")
        else:
            alias = ask("Short name for your first account ('skip' to do it later)", "personal")
        if alias in ("", "skip"):
            return
        try:
            add(alias)
        except Exception as e:
            print(f"Could not add '{alias}': {e}")


def command() -> list[str]:
    found = shutil.which("gmail-hub")
    return [found] if found else [sys.executable, "-m", "gmail_hub"]


def desktop_config() -> Path:
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    elif sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path.home() / ".config"
    return base / "Claude" / "claude_desktop_config.json"


def register_desktop(path: Path, cmd: list[str]) -> None:
    """Add our entry and keep everything else; never overwrite a file we cannot parse."""
    config = json.loads(path.read_text()) if path.exists() and path.read_text().strip() else {}
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + ".bak"))
    config.setdefault("mcpServers", {})["gmail-hub"] = {"command": cmd[0], "args": cmd[1:]}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, indent=2))


def register() -> None:
    cmd = command()
    claude = shutil.which("claude")
    if claude and yes("\nAdd to Claude Code?"):
        done = subprocess.run([claude, "mcp", "add", "gmail-hub", "--scope", "user", "--", *cmd],
                              capture_output=True, text=True)
        print("Added." if done.returncode == 0 else (done.stderr or done.stdout).strip())
    path = desktop_config()
    if path.parent.exists() and yes("Add to Claude Desktop?"):
        try:
            register_desktop(path, cmd)
            print("Added. Quit and reopen Claude Desktop.")
        except (OSError, ValueError, AttributeError, TypeError) as e:
            print(f"Left {path} unchanged ({e}). Add this command yourself: {' '.join(cmd)}")
    print(f"\nFor any other MCP client, the server command is: {' '.join(cmd)}")


def hosted_env(path: Path = Path(".env")) -> None:
    if path.exists():
        sys.exit(f"{path} already exists; not overwriting it")
    values = {
        "GMAIL_HUB_BASE_URL": ask("Public https URL of your server"),
        "GMAIL_HUB_OWNER_EMAIL": ask("Your Google address (the only one that can sign in)"),
        "GOOGLE_CLIENT_ID": ask("OAuth 'Web application' client ID"),
        "GOOGLE_CLIENT_SECRET": getpass.getpass("Client secret (hidden): ").strip(),
        "GMAIL_HUB_KEY": Fernet.generate_key().decode(),
    }
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("".join(f"{k}={v}\n" for k, v in values.items()))
    base = values["GMAIL_HUB_BASE_URL"].rstrip("/")
    print("After starting the server, run 'gmail-hub pair' on it, then add the connector.")
    print(f"Wrote {path}. Redirect URIs for the Google client:\n  {base}/auth/callback\n  {base}/accounts/callback")


def run(hosted: bool = False) -> None:
    try:
        if hosted:
            hosted_env()
            return
        google_client()
        accounts()
        register()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nStopped. Run 'gmail-hub setup' again to continue.")
