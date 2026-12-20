"""Per-account token storage and Gmail clients."""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build

SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]  # read, labels, drafts, send, trash
ALIAS_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")


def home() -> Path:
    return Path(os.environ.get("GMAIL_HUB_DIR", "~/.gmail-hub")).expanduser()


def client_file() -> Path:
    override = os.environ.get("GMAIL_HUB_CREDENTIALS", "")
    if override and "${" not in override:  # unset desktop-extension settings arrive as "${...}"
        return Path(override).expanduser()
    return home() / "credentials.json"


class LinkRefused(ValueError):
    """A refusal whose text is safe to show on the web page."""


def _fernet() -> Fernet | None:
    key = os.environ.get("GMAIL_HUB_KEY")
    return Fernet(key.encode()) if key else None


def check_alias(alias: str) -> str:
    if not ALIAS_RE.fullmatch(alias) or alias == "all":
        raise ValueError("alias must be 1-32 letters, digits, _ or - (and not 'all')")
    return alias


def _path(alias: str) -> Path:
    return home() / "tokens" / f"{check_alias(alias)}.token"


def aliases() -> list[str]:
    return sorted(p.stem for p in (home() / "tokens").glob("*.token"))


def save(alias: str, email: str, creds: Credentials) -> None:
    path = _path(alias)
    if not home().exists():
        home().mkdir(parents=True, mode=0o700)
    path.parent.mkdir(exist_ok=True, mode=0o700)
    data = json.dumps({"email": email, "creds": json.loads(creds.to_json())}).encode()
    f = _fernet()
    if f:
        data = f.encrypt(data)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")  # new 0600 file, unguessable name
    tmp = Path(tmp_name)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    tmp.replace(path)


def load(alias: str) -> dict:
    path = _path(alias)
    if not path.exists():
        raise ValueError(f"unknown account '{alias}'. Configured: {aliases() or 'none'}")
    data = path.read_bytes()
    if not data.startswith(b"{"):
        f = _fernet()
        if not f:
            raise ValueError("token is encrypted: set GMAIL_HUB_KEY")
        try:
            data = f.decrypt(data)
        except InvalidToken:
            raise ValueError("GMAIL_HUB_KEY does not match the stored token") from None
    return json.loads(data)


def remove(alias: str) -> bool:
    path = _path(alias)
    existed = path.exists()
    path.unlink(missing_ok=True)
    return existed


def credentials(alias: str) -> Credentials:
    record = load(alias)
    creds = Credentials.from_authorized_user_info(record["creds"], SCOPES)
    if not creds.valid:
        if not creds.refresh_token:
            raise ValueError(f"account '{alias}' needs to be linked again")
        creds.refresh(Request())
        save(alias, record["email"], creds)
    return creds


def client(creds: Credentials):
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def service(alias: str):
    # built per call: the underlying HTTP client is not thread-safe
    return client(credentials(alias))


def add(alias: str, creds: Credentials, expect: str = "") -> str:
    """Store a freshly authorised account; refuse to repoint an alias at another mailbox."""
    email = client(creds).users().getProfile(userId="me").execute()["emailAddress"]
    if expect and email.lower() != expect.strip().lower():
        raise LinkRefused("you signed in with a different address than the one this link was made for")
    if _path(alias).exists() and load(alias)["email"].lower() != email.lower():
        raise LinkRefused(f"alias '{alias}' already belongs to another address; remove it first")
    save(alias, email, creds)
    return email
