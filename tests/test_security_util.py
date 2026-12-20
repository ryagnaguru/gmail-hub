"""Shared helpers and fixtures for the adversarial suite (tests/test_security_*.py).

This file holds no tests. It lives under the test_security* name because the suite may only add
files with that prefix; the other modules import from it.

Safety rails applied to every test that uses the `sandbox` fixture:
  * GMAIL_HUB_DIR, HOME, the FastMCP data directory and the download folder all point into tmp_path,
    so ~/.gmail-hub, Claude's config and the real FastMCP store are never read or written;
  * every outgoing socket to a non-loopback address raises, and DNS for non-local names raises,
    so nothing can reach Google (or anything else) even by accident;
  * httpx2.AsyncClient (what FastMCP uses to talk to Google) is replaced by a scripted Google.
"""
from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import io
import json
import logging
import os
import re
import secrets
import socket
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import fastmcp
import httpx2
import pytest
from cryptography.fernet import Fernet
from fastmcp import Client
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from google.oauth2.credentials import Credentials

from gmail_hub import hosted, linking, store
from gmail_hub.server import build_server

REAL_ASYNC_CLIENT = httpx2.AsyncClient

BASE = "https://hub.test"
OWNER = "owner@example.com"
ATTACKER = "attacker@evil.example"
GOOGLE_CLIENT_ID = "hub-client-1234.apps.googleusercontent.com"

# Canaries: if any of these strings shows up in output, logs or plaintext on disk, a secret leaked.
ACCESS = "ya29.CANARY-ACCESS-TOKEN-7f3a9c"
REFRESH = "1//CANARY-REFRESH-TOKEN-b81d2e"
CLIENT_SECRET = "GOCSPX-CANARY-CLIENT-SECRET-55aa"
SIGNIN_ACCESS = "ya29.CANARY-SIGNIN-ACCESS-0c4e"
SIGNIN_REFRESH = "1//CANARY-SIGNIN-REFRESH-9d7b"
CANARIES = [ACCESS, REFRESH, CLIENT_SECRET, SIGNIN_ACCESS, SIGNIN_REFRESH]

SIGNIN_SCOPES = "openid https://www.googleapis.com/auth/userinfo.email"
POSIX = sys.platform != "win32"


# "{TMP}" is replaced with the test's own temp directory by at(): absolute and deep-traversal inputs
# must land inside the sandbox even if the guard under test is broken. No input names a real system path.
BAD_ALIASES = ["../x", "..", ".", "a/b", "a\\b", "{TMP}/abs/passwd", "../../decoy/passwd", "work/../../x", "~", "~/x",
               "", " ", "all", "work.token", "work ", " work", "work\n", "work\x00", "wörk", "wоrk", "a" * 33,
               "work;rm", "work|x", "$(id)", "`id`", "%2e%2e%2fx", "..%2fx", "C:\\gmail-hub-test-nonexistent\\x", "*", "?", "work*",
               "{work}", "work,personal", "-" * 33]


# --------------------------------------------------------------------------------------- sandbox

class GoogleMock:
    """Stands in for the three Google endpoints FastMCP's GoogleProvider calls.

    Each sign-in gets its own access token, bound to whoever `identity()` last selected, so one
    server can hold an owner session and an attacker session at the same time."""

    def __init__(self):
        self.calls: list[tuple[str, str]] = []
        self.unexpected: list[str] = []
        self.token_requests: list[dict] = []
        self.issued: list[str] = []  # access tokens handed out, oldest first
        self.people: dict[str, dict] = {}  # access token -> {"tokeninfo": ..., "userinfo": ...}
        self.token_status = 200
        self.extra: dict[str, httpx2.Response] = {}  # full URL -> canned response
        self.current: dict = {}
        self.identity(OWNER)

    @staticmethod
    def person(email, *, verified="true", aud=GOOGLE_CLIENT_ID, scope=SIGNIN_SCOPES, sub="1001") -> dict:
        tokeninfo = {"aud": aud, "azp": aud, "sub": sub, "scope": scope, "expires_in": "3000"}
        userinfo = {"id": sub}
        if email is not None:
            tokeninfo["email"] = email
            userinfo["email"] = email
        if verified is not None:
            tokeninfo["email_verified"] = verified
            userinfo["verified_email"] = str(verified).lower() == "true"
        return {"tokeninfo": tokeninfo, "userinfo": userinfo, "status": 200}

    def identity(self, email, **kwargs):
        """Who the next Google sign-in will turn out to be."""
        self.current = self.person(email, **kwargs)

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        url = str(request.url)
        self.calls.append((request.method, url))
        host, path = request.url.host, request.url.path
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        if url in self.extra:
            return self.extra[url]
        if host == "oauth2.googleapis.com" and path == "/token":
            self.token_requests.append({k: v[0] for k, v in parse_qs(request.content.decode()).items()})
            if self.token_status != 200:
                return httpx2.Response(self.token_status, json={"error": "invalid_grant"})
            n = len(self.issued) + 1
            access = f"{SIGNIN_ACCESS}-{n}"
            self.issued.append(access)
            self.people[access] = json.loads(json.dumps(self.current))
            return httpx2.Response(200, json={"access_token": access, "refresh_token": f"{SIGNIN_REFRESH}-{n}",
                                              "expires_in": 3600, "token_type": "Bearer",
                                              "scope": self.current["tokeninfo"]["scope"]})
        if host == "oauth2.googleapis.com" and path == "/tokeninfo":
            who = self.people.get(bearer)
            if not who or who["status"] != 200:
                return httpx2.Response(400, json={"error": "invalid_token"})
            return httpx2.Response(200, json=who["tokeninfo"])
        if host == "www.googleapis.com" and path == "/oauth2/v2/userinfo":
            who = self.people.get(bearer)
            if not who or who["status"] != 200:
                return httpx2.Response(401, json={"error": "invalid_token"})
            return httpx2.Response(200, json=who["userinfo"])
        self.unexpected.append(url)
        return httpx2.Response(599, text="blocked by test sandbox")


class Sandbox:
    def __init__(self, tmp_path: Path, google: GoogleMock):
        self.tmp = tmp_path
        # nested several levels deep so that "../../.." style inputs still resolve inside tmp_path
        nest = tmp_path / "n1" / "n2" / "n3" / "n4"
        self.hub = nest / "hub"
        self.home = tmp_path / "home"
        self.fastmcp_home = tmp_path / "fastmcp"
        self.downloads = nest / "downloads"
        self.blocked_writes: list[str] = []
        self.google = google
        self.browser_opened: list[str] = []


def at(value: str, box: "Sandbox") -> str:
    """Resolve the {TMP} placeholder used in hostile inputs."""
    return value.replace("{TMP}", str(box.tmp))


def _confine_writes(box: "Sandbox", monkeypatch) -> None:
    """Hard rail: while a test runs, creating, writing, renaming or deleting anything outside the
    temp area raises instead of happening. If a path or alias guard ever regresses, the hostile input
    fails the test here and never touches a real file."""
    allowed = [os.path.realpath(box.tmp), os.path.realpath(tempfile.gettempdir())]

    def outside(path) -> bool:
        if isinstance(path, int):
            return False
        try:
            text = os.fspath(path)
            if isinstance(text, bytes):
                text = os.fsdecode(text)
            real = os.path.join(os.path.realpath(os.path.dirname(text) or "."), os.path.basename(text))
        except (TypeError, ValueError):
            return False
        if real == os.devnull:
            return False
        return not any(real == root or real.startswith(root + os.sep) for root in allowed)

    def refuse(path, what):
        box.blocked_writes.append(f"{what} {os.fspath(path)!r}")
        raise PermissionError(f"test sandbox blocked {what} outside the temp area: {os.fspath(path)!r}")

    real_open, real_os_open = io.open, os.open

    def guarded_open(file, mode="r", *args, **kwargs):
        if any(ch in str(mode) for ch in "wax+") and outside(file):
            refuse(file, "open-for-write")
        return real_open(file, mode, *args, **kwargs)

    def guarded_os_open(path, flags, *args, **kwargs):
        writing = flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        if writing and "dir_fd" not in kwargs and outside(path):
            refuse(path, "os.open-for-write")
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(io, "open", guarded_open)
    monkeypatch.setattr("builtins.open", guarded_open)
    monkeypatch.setattr(os, "open", guarded_os_open)
    for name in ("unlink", "remove", "rmdir", "mkdir", "symlink", "link", "rename", "replace", "truncate", "chmod"):
        real = getattr(os, name)

        def guarded(*args, _real=real, _name=name, **kwargs):
            targets = args[:2] if _name in ("symlink", "link", "rename", "replace") else args[:1]
            if _name in ("symlink", "link"):
                targets = args[1:2]
            for target in targets:
                if "dir_fd" not in kwargs and outside(target):
                    refuse(target, f"os.{_name}")
            return _real(*args, **kwargs)
        monkeypatch.setattr(os, name, guarded)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    google = GoogleMock()
    box = Sandbox(tmp_path, google)
    box.home.mkdir()
    box.hub.parent.mkdir(parents=True)
    _confine_writes(box, monkeypatch)
    monkeypatch.setenv("GMAIL_HUB_DIR", str(box.hub))
    monkeypatch.setenv("GMAIL_HUB_DOWNLOADS", str(box.downloads))
    monkeypatch.setenv("HOME", str(box.home))
    monkeypatch.setenv("USERPROFILE", str(box.home))
    monkeypatch.setenv("APPDATA", str(box.home / "AppData"))
    monkeypatch.setattr(fastmcp.settings, "home", box.fastmcp_home)
    for name in ("GMAIL_HUB_KEY", "GMAIL_HUB_ALLOW_SEND", "GMAIL_HUB_CREDENTIALS", "GMAIL_HUB_CLIENT_REDIRECTS",
                 "GMAIL_HUB_BASE_URL", "GMAIL_HUB_OWNER_EMAIL", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
                 "HOST", "PORT", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    for name in [n for n in os.environ if n.startswith("FASTMCP_")]:
        monkeypatch.delenv(name, raising=False)

    # no real network, ever
    real_connect, real_connect_ex, real_getaddrinfo = socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo
    local = {"127.0.0.1", "::1", "localhost"}

    def check(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and str(address[0]) not in local:
            raise OSError(f"test sandbox blocked a network connection to {address!r}")

    def connect(self, address):
        check(self, address)
        return real_connect(self, address)

    def connect_ex(self, address):
        check(self, address)
        return real_connect_ex(self, address)

    def getaddrinfo(host, *args, **kwargs):
        if host is not None and str(host) not in local:
            raise socket.gaierror(f"test sandbox blocked DNS for {host!r}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)

    class ScriptedGoogleClient(REAL_ASYNC_CLIENT):
        def __init__(self, *args, **kwargs):
            if "transport" not in kwargs:
                kwargs["transport"] = httpx2.MockTransport(google.handler)
                kwargs.pop("proxy", None)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx2, "AsyncClient", ScriptedGoogleClient)
    monkeypatch.setattr("webbrowser.open", lambda url, *a, **k: box.browser_opened.append(url) or True)
    linking.status.clear()
    yield box
    linking.status.clear()
    assert not box.blocked_writes, f"code under test tried to write outside the sandbox: {box.blocked_writes}"
    assert not google.unexpected, f"code under test tried to reach unexpected hosts: {google.unexpected}"


@pytest.fixture
def logs():
    """Everything logged at INFO and above (the level a production server runs at)."""
    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setLevel(logging.INFO)
    # the test's own HTTP client logs "HTTP Request: GET https://hub.test/...": that is the attacker's
    # side of the wire, not something the server wrote
    handler.addFilter(lambda record: not (record.name.startswith("httpx2") and (
        BASE in record.getMessage() or "http://127.0.0.1" in record.getMessage())))
    names = ["", "fastmcp", "mcp", "uvicorn", "uvicorn.error", "uvicorn.access", "gmail_hub", "google",
             "googleapiclient", "oauthlib", "requests_oauthlib", "httpx2", "urllib3"]
    saved = []
    for name in names:
        logger = logging.getLogger(name)
        saved.append((logger, logger.level))
        logger.addHandler(handler)
        if logger.getEffectiveLevel() > logging.INFO:
            logger.setLevel(logging.INFO)
    yield buffer
    for logger, level in saved:
        logger.removeHandler(handler)
        logger.setLevel(level)


# ------------------------------------------------------------------------------------ fake Gmail

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def message(headers: dict | None = None, body: str = "hello", mid: str = "m1") -> dict:
    h = {"From": "Alice <alice@example.org>", "To": OWNER, "Subject": "Hi", "Date": "Mon, 1 Jan 2026 00:00:00 +0000",
         "Message-ID": "<abc@example.org>"}
    h.update(headers or {})
    return {"id": mid, "threadId": "t1", "labelIds": ["INBOX"], "snippet": body[:20],
            "payload": {"mimeType": "text/plain", "headers": [{"name": k, "value": v} for k, v in h.items()],
                        "body": {"data": b64(body.encode())}}}


class _Node:
    def __init__(self, gmail: "FakeGmail", path: tuple, kwargs: dict):
        self._gmail, self._path, self._kwargs = gmail, path, kwargs

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda **kwargs: _Node(self._gmail, self._path + (name,), kwargs)

    def execute(self):
        return self._gmail.respond(".".join(self._path), self._kwargs)


class FakeGmail:
    """Records every Gmail API call the tools make; nothing leaves the process."""

    def __init__(self, email: str = OWNER):
        self.email = email
        self.calls: list[tuple[str, dict]] = []
        self.built = 0
        self.message = message()
        self.attachment = b"attachment-bytes"
        self.fail: Exception | None = None

    def client(self, creds=None):
        self.built += 1
        return _Node(self, (), {})

    def paths(self) -> list[str]:
        return [p for p, _ in self.calls]

    def sends(self) -> list[tuple[str, dict]]:
        return [(p, k) for p, k in self.calls if p.split(".")[-1] == "send"]

    def respond(self, path: str, kwargs: dict):
        self.calls.append((path, kwargs))
        if self.fail:
            raise self.fail
        match path:
            case "users.getProfile":
                return {"emailAddress": self.email}
            case "users.messages.list":
                return {"messages": [{"id": self.message["id"]}]}
            case "users.messages.get":
                return self.message
            case "users.threads.get":
                return {"messages": [self.message]}
            case "users.labels.list":
                return {"labels": [{"id": "INBOX", "name": "INBOX", "type": "system"}]}
            case "users.messages.modify" | "users.messages.trash":
                return {"id": kwargs.get("id", "m1"), "labelIds": []}
            case "users.drafts.create":
                return {"id": "d1", "message": {"id": "m2"}}
            case "users.messages.send" | "users.drafts.send":
                return {"id": "s1", "threadId": "t1"}
            case "users.messages.attachments.get":
                return {"data": b64(self.attachment)}
        raise AssertionError(f"tool made an unexpected Gmail call: {path}")


@pytest.fixture
def gmail(sandbox, monkeypatch):
    fake = FakeGmail()
    monkeypatch.setattr(store, "client", fake.client)
    return fake


def creds(access: str = ACCESS, refresh: str = REFRESH, expired: bool = False) -> Credentials:
    expiry = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(hours=-1 if expired else 1)
    return Credentials(token=access, refresh_token=refresh, client_id=GOOGLE_CLIENT_ID, client_secret=CLIENT_SECRET,
                       token_uri="https://oauth2.googleapis.com/token", scopes=store.SCOPES, expiry=expiry)


def seed(alias: str = "work", email: str = OWNER, expired: bool = False) -> Path:
    store.save(alias, email, creds(expired=expired))
    return store.home() / "tokens" / f"{alias}.token"


def tree(root: Path) -> dict[str, bytes]:
    """Relative path -> content for every regular file (symlinks are reported, not followed)."""
    out = {}
    if not root.exists():
        return out
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            out[str(path.relative_to(root))] = b"<symlink>" + os.readlink(path).encode()
        elif path.is_file():
            out[str(path.relative_to(root))] = path.read_bytes()
    return out


def leaks(text: str | bytes, needles=CANARIES) -> list[str]:
    if isinstance(text, bytes):
        return [n for n in needles if n.encode() in text]
    return [n for n in needles if n in text]


def files_leaking(root: Path, needles=CANARIES) -> dict[str, list[str]]:
    return {name: hit for name, data in tree(root).items() if (hit := leaks(data, needles))}


# ------------------------------------------------------------------------------- local (stdio) mode

def local_tools(server=None) -> set[str]:
    async def go():
        async with Client(server or build_server()) as c:
            return {t.name for t in await c.list_tools()}
    return asyncio.run(go())


def local_call(name: str, args: dict, server=None) -> tuple[bool, str]:
    """Call a tool through the real FastMCP client. Returns (is_error, everything the model would see)."""
    async def go():
        async with Client(server or build_server()) as c:
            try:
                r = await c.call_tool(name, args, raise_on_error=False)
            except Exception as e:  # unknown tool, validation error surfaced as protocol error, ...
                return True, f"{type(e).__name__}: {e}"
            text = "\n".join(getattr(block, "text", "") or "" for block in r.content)
            structured = json.dumps(r.structured_content, default=str) if r.structured_content is not None else ""
            return bool(r.is_error), text + "\n" + structured
    return asyncio.run(go())


# ---------------------------------------------------------------------------------- hosted mode

STATIC_TOKENS = {
    "owner-token": {"client_id": "c-owner", "scopes": [], "email": OWNER, "email_verified": "true"},
    "attacker-token": {"client_id": "c-attacker", "scopes": [], "email": ATTACKER, "email_verified": "true"},
    "unverified-token": {"client_id": "c-unverified", "scopes": [], "email": OWNER, "email_verified": "false"},
}

MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}

INIT_PARAMS = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "sec-test", "version": "1"}}

# every request method in the MCP spec, plus ones a server might grow, plus junk
MCP_METHODS: dict[str, dict] = {
    "initialize": INIT_PARAMS,
    "ping": {},
    "tools/list": {},
    "tools/call": {"name": "list_accounts", "arguments": {}},
    "resources/list": {},
    "resources/templates/list": {},
    "resources/read": {"uri": "file:///gmail-hub-test-nonexistent/secret"},
    "resources/subscribe": {"uri": "gmail://work"},
    "resources/unsubscribe": {"uri": "gmail://work"},
    "prompts/list": {},
    "prompts/get": {"name": "anything"},
    "completion/complete": {"ref": {"type": "ref/prompt", "name": "x"}, "argument": {"name": "a", "value": "b"}},
    "logging/setLevel": {"level": "debug"},
    "server/discover": {},
    "tasks/list": {},
    "tasks/get": {"taskId": "x"},
    "tasks/result": {"taskId": "x"},
    "tasks/cancel": {"taskId": "x"},
    "sampling/createMessage": {"messages": [], "maxTokens": 1},
    "elicitation/create": {"message": "x", "requestedSchema": {"type": "object", "properties": {}}},
    "roots/list": {},
    "no/such/method": {},
}

HOSTED_TOOL_CALLS: dict[str, dict] = {
    "list_accounts": {},
    "search_mail": {"query": "is:unread"},
    "get_message": {"account": "work", "message_id": "m1"},
    "get_thread": {"account": "work", "thread_id": "t1"},
    "list_labels": {"account": "work"},
    "modify_labels": {"account": "work", "message_id": "m1", "remove": ["UNREAD"]},
    "trash_message": {"account": "work", "message_id": "m1"},
    "create_draft": {"account": "work", "to": "bob@example.org", "subject": "s", "body": "b"},
    "reply": {"account": "work", "message_id": "m1", "body": "b"},
    "send_message": {"account": "work", "to": "bob@example.org", "subject": "s", "body": "b"},
    "unlink_account": {"alias": "work"},
    "link_account": {"alias": "work2", "email": "work2@example.net"},
    "download_attachment": {"account": "work", "message_id": "m1", "attachment_id": "a1", "filename": "x.txt"},
}


def static_hosted(owner: str = OWNER, tokens: dict | None = None, **app_kwargs):
    """The hosted server exactly as build_hosted makes it, with a fixed token table instead of Google."""
    mcp = hosted.build_hosted(base_url=BASE, owner=owner, client_id=GOOGLE_CLIENT_ID, client_secret=CLIENT_SECRET,
                              auth=StaticTokenVerifier(tokens=tokens or STATIC_TOKENS))
    kwargs = {"stateless_http": True, "json_response": True, "allowed_hosts": ["hub.test"]}
    kwargs.update(app_kwargs)
    return mcp.http_app(**kwargs)


def drive(app, scenario, base_url: str = BASE):
    """Run `await scenario(client)` against the ASGI app inside its lifespan, on one event loop."""
    async def go():
        async with app.router.lifespan_context(app):
            async with REAL_ASYNC_CLIENT(transport=httpx2.ASGITransport(app=app), base_url=base_url,
                                         follow_redirects=False) as c:
                return await scenario(c)
    return asyncio.run(go())


def parse_rpc(response) -> dict | None:
    """JSON-RPC body from either a JSON or an SSE response."""
    text = response.text
    if "text/event-stream" in response.headers.get("content-type", ""):
        for line in text.splitlines():
            if line.startswith("data:") and line[5:].strip():
                return json.loads(line[5:])
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


async def rpc(c, method: str, params: dict | None = None, *, token: str | None = None, session: str | None = None,
              headers: dict | None = None, path: str = "/mcp", notification: bool = False):
    h = dict(MCP_HEADERS)
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    if session:
        h["Mcp-Session-Id"] = session
    h.update(headers or {})
    body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if not notification:
        body["id"] = 1
    return await c.post(path, headers=h, json=body)


async def open_session(c, token: str) -> str | None:
    """MCP handshake for the stateful transport that `gmail-hub serve` really runs."""
    r = await rpc(c, "initialize", INIT_PARAMS, token=token)
    session = r.headers.get("mcp-session-id")
    body = parse_rpc(r) or {}
    if r.status_code != 200 or "result" not in body or not session:
        return None
    await rpc(c, "notifications/initialized", token=token, session=session, notification=True)
    return session


def rpc_granted(response) -> bool:
    """True when the server actually served the request (a JSON-RPC result that is not a tool error)."""
    body = parse_rpc(response)
    if response.status_code != 200 or not isinstance(body, dict) or "result" not in body:
        return False
    return not (isinstance(body["result"], dict) and body["result"].get("isError"))


class Served:
    def __init__(self):
        self.app = None
        self.config = None
        self.mcp = None
        self.auth = None
        self.run_kwargs: dict = {}
        self.key = ""


def serve_real(monkeypatch, **env) -> Served:
    """Run the real `gmail-hub serve` entry point and capture the ASGI app uvicorn would have served."""
    import uvicorn

    hosted.open_pairing()  # the sign-in tests act as a client connecting during the window
    served = Served()
    served.key = Fernet.generate_key().decode()
    values = {"GMAIL_HUB_BASE_URL": BASE, "GMAIL_HUB_OWNER_EMAIL": OWNER, "GOOGLE_CLIENT_ID": GOOGLE_CLIENT_ID,
              "GOOGLE_CLIENT_SECRET": CLIENT_SECRET, "GMAIL_HUB_KEY": served.key}
    values.update(env)
    for name, value in values.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)

    async def fake_serve(self, sockets=None):
        served.app, served.config = self.config.app, self.config

    real_build = hosted.build_hosted

    def spy_build(**kwargs):
        served.mcp = real_build(**kwargs)
        served.auth = kwargs["auth"]
        return served.mcp

    real_run = fastmcp.FastMCP.run

    def spy_run(self, *args, **kwargs):
        served.run_kwargs = kwargs
        return real_run(self, *args, **kwargs)

    monkeypatch.setattr(uvicorn.Server, "serve", fake_serve)
    monkeypatch.setattr(hosted, "build_hosted", spy_build)
    monkeypatch.setattr(fastmcp.FastMCP, "run", spy_run)
    hosted.serve()
    assert served.app is not None, "serve() did not start an HTTP server"
    return served


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


REGISTRATION = {"client_name": "sec-test", "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}


async def register(c, redirect_uri: str, **extra):
    return await c.post("/register", json={**REGISTRATION, "redirect_uris": [redirect_uri], **extra})


def form_fields(html_text: str) -> dict[str, str]:
    return dict(re.findall(r'name="(txn_id|csrf_token)" value="([^"]+)"', html_text))


def query(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}


async def sign_in(c, redirect_uri: str = "http://localhost:43210/callback") -> dict:
    """The whole MCP OAuth dance a real client performs against `gmail-hub serve`, Google scripted.
    Returns the hub's token response plus the intermediate values."""
    r = await register(c, redirect_uri)
    assert r.status_code == 201, r.text
    client_id = r.json()["client_id"]
    verifier, challenge = pkce()
    r = await c.get("/authorize", params={"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
                                          "code_challenge": challenge, "code_challenge_method": "S256",
                                          "state": "client-state", "scope": SIGNIN_SCOPES, "resource": f"{BASE}/mcp"})
    assert r.status_code == 302 and urlparse(r.headers["location"]).path == "/consent", (r.status_code, r.text[:300])
    consent_url = r.headers["location"]
    r = await c.get(consent_url)
    assert r.status_code == 200
    r = await c.post("/consent", data={**form_fields(r.text), "submit": "true", "action": "approve"})
    assert r.status_code == 302 and r.headers["location"].startswith("https://accounts.google.com/"), r.text[:300]
    google_url = r.headers["location"]
    r = await c.get("/auth/callback", params={"code": "google-auth-code", "state": query(google_url)["state"]})
    assert r.status_code == 302 and r.headers["location"].startswith(redirect_uri), (r.status_code, r.text[:300])
    code = query(r.headers["location"])["code"]
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "client_id": client_id,
            "code_verifier": verifier, "resource": f"{BASE}/mcp"}
    r = await c.post("/token", data=form)
    assert r.status_code == 200, r.text
    return {**r.json(), "client_id": client_id, "code": code, "verifier": verifier, "redirect_uri": redirect_uri,
            "google_url": google_url, "token_form": form}
