"""Hosted mode: Streamable HTTP, Google sign-in, e-mail allowlist, browser account linking."""
from __future__ import annotations

import html
import os
import secrets
import sys
import time
from urllib.parse import urlparse

from cryptography.fernet import Fernet
from fastmcp.exceptions import AuthorizationError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware
from google_auth_oauthlib.flow import Flow
from starlette.requests import Request
from starlette.responses import HTMLResponse

from . import store
from .server import build_server

LINK_TTL = 600
DEFAULT_REDIRECTS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
    "http://localhost:*",
    "http://127.0.0.1:*",
]


def _csv(value: str) -> list[str]:
    return [x.strip() for x in value.split(",") if x.strip()]


class Allowlist(Middleware):
    """Every MCP request must come from a verified, allow-listed Google address."""

    def __init__(self, emails: list[str]):
        self.emails = {e.lower() for e in emails}

    async def on_request(self, context, call_next):
        token = get_access_token()
        claims = token.claims if token else {}
        verified = str(claims.get("email_verified")).lower() == "true"
        if not verified or str(claims.get("email", "")).lower() not in self.emails:
            raise AuthorizationError("this Google account is not allowed to use this server")
        return await call_next(context)


def build_hosted(*, base_url: str, allowed: list[str], client_id: str, client_secret: str, auth):
    base_url = base_url.rstrip("/")
    mcp = build_server(hosted=True, auth=auth)
    mcp.add_middleware(Allowlist(allowed))
    pending: dict[str, tuple[str, str, float]] = {}  # state -> (alias, pkce verifier, expiry)

    def make_flow(**kwargs) -> Flow:
        config = {"web": {"client_id": client_id, "client_secret": client_secret,
                          "auth_uri": "https://accounts.google.com/o/oauth2/v2/auth",
                          "token_uri": "https://oauth2.googleapis.com/token"}}
        return Flow.from_client_config(config, scopes=store.SCOPES,
                                       redirect_uri=f"{base_url}/accounts/callback", **kwargs)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": False})
    def link_account(alias: str) -> dict:
        """Get a one-time URL that links a Gmail account under this alias. Give the URL to the user."""
        store.check_alias(alias)
        now = time.time()
        for state in [s for s, v in pending.items() if v[2] < now]:
            del pending[state]
        flow = make_flow(autogenerate_code_verifier=True)
        url, state = flow.authorization_url(access_type="offline", prompt="consent select_account",
                                            state=secrets.token_urlsafe(32))
        pending[state] = (alias, flow.code_verifier, now + LINK_TTL)
        return {"url": url, "expires_in_minutes": LINK_TTL // 60}

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True})
    def unlink_account(alias: str) -> dict:
        """Delete the stored token for an account."""
        return {"account": alias, "removed": store.remove(alias),
                "note": "also revoke access at https://myaccount.google.com/permissions"}

    def page(text: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(f"<!doctype html><meta charset=utf-8><title>Gmail Hub</title><p>{html.escape(text)}</p>",
                            status_code=status, headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})

    @mcp.custom_route("/accounts/callback", methods=["GET"])
    async def accounts_callback(request: Request) -> HTMLResponse:
        entry = pending.pop(request.query_params.get("state", ""), None)  # single use
        code = request.query_params.get("code")
        if not entry or entry[2] < time.time() or not code:
            return page("This link is invalid or expired. Ask for a new one.", 400)
        alias, verifier, _ = entry
        try:
            flow = make_flow(code_verifier=verifier)
            flow.fetch_token(code=code)
            email = store.add(alias, flow.credentials)
        except ValueError as e:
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
    required = ["GMAIL_HUB_BASE_URL", "GMAIL_HUB_ALLOWED_EMAILS", "GOOGLE_CLIENT_ID",
                "GOOGLE_CLIENT_SECRET", "GMAIL_HUB_KEY"]
    missing = [k for k in required if not os.environ.get(k)]
    if missing:
        sys.exit(f"hosted mode needs these environment variables: {', '.join(missing)}")
    base_url = os.environ["GMAIL_HUB_BASE_URL"].rstrip("/")
    url = urlparse(base_url)
    if url.scheme != "https" and url.hostname not in ("localhost", "127.0.0.1"):
        sys.exit("GMAIL_HUB_BASE_URL must be https")
    Fernet(os.environ["GMAIL_HUB_KEY"].encode())  # fail fast on a malformed key

    from fastmcp.server.auth.providers.google import GoogleProvider

    client_id = os.environ["GOOGLE_CLIENT_ID"]
    client_secret = os.environ["GOOGLE_CLIENT_SECRET"]
    auth = GoogleProvider(
        client_id=client_id, client_secret=client_secret, base_url=base_url,
        required_scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"],
        allowed_client_redirect_uris=_csv(os.environ.get("GMAIL_HUB_CLIENT_REDIRECTS", "")) or DEFAULT_REDIRECTS,
    )
    mcp = build_hosted(base_url=base_url, allowed=_csv(os.environ["GMAIL_HUB_ALLOWED_EMAILS"]),
                       client_id=client_id, client_secret=client_secret, auth=auth)
    mcp.run(transport="http", host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8000")),
            allowed_hosts=[url.netloc, "localhost:*", "127.0.0.1:*"],
            uvicorn_config={"access_log": False})  # access logs would record OAuth codes
