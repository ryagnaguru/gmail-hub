"""Hosted mode: Streamable HTTP, one owner, who signs in with Google, and browser account linking."""
from __future__ import annotations

import html
import os
import re
import secrets
import sys
import time
from urllib.parse import urlparse

from cryptography.fernet import Fernet
from fastmcp.exceptions import AuthorizationError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware
from google_auth_oauthlib.flow import Flow
from starlette.middleware import Middleware as ASGIMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse

from . import store
from .server import build_server

LINK_TTL = 600
DEFAULT_REDIRECTS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
    "http://localhost:*",
    "http://127.0.0.1:*",
]


PAIR_TTL = 600
MAX_OAUTH_BODY = 65536
ADDRESS = re.compile(r"[^@\s,]+@[^@\s,]+\.[^@\s,]+")


def open_pairing(seconds: int = PAIR_TTL) -> None:
    """Let a new MCP client connect for a few minutes (`gmail-hub pair`)."""
    store.home().mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(store.home() / "pair-until", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(str(time.time() + seconds))


def pairing_open() -> bool:
    try:
        return time.time() < float((store.home() / "pair-until").read_text())
    except (OSError, ValueError):
        return False


class PairingGate:
    """Outside a pairing window nobody can register or approve a new client, so a stranger cannot
    send the owner an approval link. Existing connections keep refreshing. Also caps request bodies."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope["path"].rstrip("/")
            refusal = None
            if path.endswith(("/register", "/authorize")) and not pairing_open():
                refusal = PlainTextResponse("Pairing is closed. The owner can run: gmail-hub pair", 403)
            elif path.endswith(("/register", "/authorize", "/token", "/consent")) and scope["method"] == "POST":
                length = dict(scope["headers"]).get(b"content-length", b"")
                if not length.isdigit() or int(length) > MAX_OAUTH_BODY:
                    refusal = PlainTextResponse("Request body too large", 413)
            if refusal:
                await refusal(scope, receive, send)
                return
        await self.app(scope, receive, send)


def is_owner(token, owner: str) -> bool:
    claims = token.claims if token else {}
    email = claims.get("email")
    return (str(claims.get("email_verified")).lower() == "true" and isinstance(email, str)
            and email.isascii() and email.lower() == owner)


def restrict_to_owner(auth, owner: str) -> None:
    """Anyone but the owner is simply not authenticated (401), before any session exists."""
    verify = auth.verify_token

    async def verify_owner(token: str):
        found = await verify(token)
        return found if is_owner(found, owner) else None

    auth.verify_token = verify_owner


def _csv(value: str) -> list[str]:
    return [x.strip() for x in value.split(",") if x.strip()]


class OwnerOnly(Middleware):
    """This server belongs to one person: every request must come from their verified Google address."""

    def __init__(self, owner: str):
        self.owner = owner.strip().lower()

    async def on_message(self, context, call_next):  # second layer behind restrict_to_owner
        if not is_owner(get_access_token(), self.owner):
            raise AuthorizationError("this server belongs to someone else")
        return await call_next(context)


def build_hosted(*, base_url: str, owner: str, client_id: str, client_secret: str, auth):
    base_url = base_url.rstrip("/")
    restrict_to_owner(auth, owner.strip().lower())
    mcp = build_server(hosted=True, auth=auth)
    mcp.add_middleware(OwnerOnly(owner))
    pending: dict[str, tuple[str, str, float, str]] = {}  # state -> (alias, pkce verifier, expiry, address)

    def make_flow(**kwargs) -> Flow:
        config = {"web": {"client_id": client_id, "client_secret": client_secret,
                          "auth_uri": "https://accounts.google.com/o/oauth2/v2/auth",
                          "token_uri": "https://oauth2.googleapis.com/token"}}
        return Flow.from_client_config(config, scopes=store.SCOPES,
                                       redirect_uri=f"{base_url}/accounts/callback", **kwargs)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": False})
    def link_account(alias: str, email: str) -> dict:
        """Get a one-time URL that links the Gmail address `email` under this alias. Ask the user which
        address they mean; only that address can complete the link. Give the URL to the user."""
        store.check_alias(alias)
        if not ADDRESS.fullmatch(email.strip()):
            raise ValueError("email must be the Gmail address to link")
        now = time.time()
        for state in [s for s, v in pending.items() if v[2] < now]:
            del pending[state]
        flow = make_flow(autogenerate_code_verifier=True)
        url, state = flow.authorization_url(access_type="offline", prompt="consent select_account",
                                            login_hint=email.strip(), state=secrets.token_urlsafe(32))
        pending[state] = (alias, flow.code_verifier, now + LINK_TTL, email.strip())
        return {"url": url, "expires_in_minutes": LINK_TTL // 60}

    def page(text: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(f"<!doctype html><meta charset=utf-8><title>Gmail Hub</title><p>{html.escape(text)}</p>",
                            status_code=status, headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})

    @mcp.custom_route("/accounts/callback", methods=["GET"])
    async def accounts_callback(request: Request) -> HTMLResponse:
        entry = pending.pop(request.query_params.get("state", ""), None)  # single use
        code = request.query_params.get("code")
        if not entry or entry[2] < time.time() or not code:
            return page("This link is invalid or expired. Ask for a new one.", 400)
        alias, verifier, _, expected = entry
        try:
            flow = make_flow(code_verifier=verifier)
            flow.fetch_token(code=code)
            email = store.add(alias, flow.credentials, expect=expected)
        except store.LinkRefused as e:
            return page(str(e), 400)
        except Exception as e:
            print(f"link failed: {type(e).__name__}", file=sys.stderr)
            return page("Linking failed. Make sure you granted Gmail access, then try a new link.", 400)
        return page(f"Linked {email} as '{alias}'. You can close this tab.")

    @mcp.custom_route("/health", methods=["GET"])
    async def health(request: Request) -> HTMLResponse:
        return HTMLResponse("ok")

    return mcp


def serve() -> None:
    required = ["GMAIL_HUB_BASE_URL", "GMAIL_HUB_OWNER_EMAIL", "GOOGLE_CLIENT_ID",
                "GOOGLE_CLIENT_SECRET", "GMAIL_HUB_KEY"]
    missing = [k for k in required if not os.environ.get(k)]
    if missing:
        sys.exit(f"hosted mode needs these environment variables: {', '.join(missing)}")
    base_url = os.environ["GMAIL_HUB_BASE_URL"].rstrip("/")
    url = urlparse(base_url)
    if url.scheme != "https" and url.hostname not in ("localhost", "127.0.0.1"):
        sys.exit("GMAIL_HUB_BASE_URL must be https")
    if len(os.environ["GMAIL_HUB_OWNER_EMAIL"].replace(",", " ").split()) != 1:
        sys.exit("GMAIL_HUB_OWNER_EMAIL takes exactly one address: each person runs their own copy")
    owner = os.environ["GMAIL_HUB_OWNER_EMAIL"].strip()
    if not (owner.isascii() and ADDRESS.fullmatch(owner)):
        sys.exit("GMAIL_HUB_OWNER_EMAIL must be one plain e-mail address")
    Fernet(os.environ["GMAIL_HUB_KEY"].encode())  # fail fast on a malformed key

    from fastmcp.server.auth.providers.google import GoogleProvider

    client_id = os.environ["GOOGLE_CLIENT_ID"]
    client_secret = os.environ["GOOGLE_CLIENT_SECRET"]
    auth = GoogleProvider(
        client_id=client_id, client_secret=client_secret, base_url=base_url,
        required_scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"],
        enable_cimd=False,
        allowed_client_redirect_uris=_csv(os.environ.get("GMAIL_HUB_CLIENT_REDIRECTS", "")) or DEFAULT_REDIRECTS,
    )
    mcp = build_hosted(base_url=base_url, owner=os.environ["GMAIL_HUB_OWNER_EMAIL"],
                       client_id=client_id, client_secret=client_secret, auth=auth)
    mcp.run(transport="http", host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8000")),
            host_origin_protection=True,  # also when bound to 0.0.0.0 in a container
            allowed_hosts=[url.netloc, "localhost:*", "127.0.0.1:*"],
            allowed_origins=[base_url],
            middleware=[ASGIMiddleware(PairingGate)],
            uvicorn_config={"access_log": False})  # access logs would record OAuth codes
