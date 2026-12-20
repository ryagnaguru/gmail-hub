"""Hosted mode through the real entry point: `gmail-hub serve` with FastMCP's GoogleProvider.

hosted.serve() runs for real; only uvicorn's socket loop is replaced so the ASGI app it built can be
driven in-process, and Google's three HTTP endpoints are scripted. Everything else (dynamic client
registration, consent, PKCE, the hub's own JWTs, GoogleTokenVerifier, OwnerOnly) is the shipping code.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
from urllib.parse import urlparse

import httpx2
import pytest
from fastmcp.server.auth.providers.google import GoogleProvider, GoogleTokenVerifier

from gmail_hub import hosted
from test_security_util import (ATTACKER, BASE, CLIENT_SECRET, GOOGLE_CLIENT_ID, HOSTED_TOOL_CALLS, MCP_METHODS,
                                OWNER, POSIX, REAL_ASYNC_CLIENT, SIGNIN_ACCESS, SIGNIN_REFRESH, SIGNIN_SCOPES,
                                GoogleMock, drive, files_leaking, form_fields, gmail, leaks, logs, open_session,
                                parse_rpc, pkce, query, register, rpc, rpc_granted, sandbox, seed, serve_real,
                                sign_in, tree)

MAILBOX = "private-mailbox-7731@example.net"


@pytest.fixture
def served(sandbox, gmail, monkeypatch):
    hub = serve_real(monkeypatch)
    seed("work", MAILBOX)  # GMAIL_HUB_KEY is set by serve_real, so this is stored encrypted
    return hub


async def everything(c, token, session=None) -> list[tuple[str, object]]:
    """Fire every MCP method and every tool; return the ones the server actually served."""
    served_ok = []
    for method, params in MCP_METHODS.items():
        r = await rpc(c, method, params, token=token, session=session)
        if rpc_granted(r):
            served_ok.append((method, r.text[:200]))
    for name, args in HOSTED_TOOL_CALLS.items():
        r = await rpc(c, "tools/call", {"name": name, "arguments": args}, token=token, session=session)
        if rpc_granted(r):
            served_ok.append((f"tool:{name}", r.text[:200]))
    return served_ok


# ----------------------------------------------------------------------- what serve() really builds

def test_serve_builds_the_locked_down_configuration(served):
    auth = served.auth
    assert isinstance(auth, GoogleProvider)
    verifier = auth._token_validator
    assert isinstance(verifier, GoogleTokenVerifier)
    assert verifier.audience == GOOGLE_CLIENT_ID, "sign-in tokens minted for other Google apps would be accepted"
    assert set(verifier.required_scopes) == {"openid", "https://www.googleapis.com/auth/userinfo.email"}
    assert auth._allowed_client_redirect_uris == hosted.DEFAULT_REDIRECTS
    assert auth._require_authorization_consent is True
    assert [m for m in served.mcp.middleware if isinstance(m, hosted.OwnerOnly)], "OwnerOnly is not installed"
    assert next(m for m in served.mcp.middleware if isinstance(m, hosted.OwnerOnly)).owner == OWNER
    assert served.config.access_log is False, "uvicorn access logs would record OAuth codes and link states"
    assert served.config.host == "127.0.0.1", "default bind must be loopback (the proxy/tunnel faces the internet)"


def test_default_redirect_list_is_tight():
    for pattern in hosted.DEFAULT_REDIRECTS:
        assert pattern in ("https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback",
                           "http://localhost:*", "http://127.0.0.1:*")


def test_hosted_tool_surface(served):
    """Hosted mode must not offer tools that read or write the server's own disk."""
    async def go(c):
        token = (await sign_in(c))["access_token"]
        return await rpc(c, "tools/list", token=token, session=await open_session(c, token))
    tools = {t["name"] for t in parse_rpc(drive(served.app, go))["result"]["tools"]}
    assert "download_attachment" not in tools
    assert "send_message" not in tools
    assert tools == {"list_accounts", "search_mail", "get_message", "get_thread", "list_labels", "modify_labels",
                     "trash_message", "create_draft", "reply", "unlink_account", "link_account"}


# --------------------------------------------------------------------------------------- no token

def test_real_server_without_token_refuses_everything(served, gmail, sandbox):
    before = tree(sandbox.hub)

    async def go(c):
        out = []
        for method, params in MCP_METHODS.items():
            out.append((method, await rpc(c, method, params)))
        for name, args in HOSTED_TOOL_CALLS.items():
            out.append((name, await rpc(c, "tools/call", {"name": name, "arguments": args})))
        for verb in ("GET", "DELETE"):
            out.append((verb, await c.request(verb, "/mcp", headers={"Accept": "text/event-stream"})))
        return out
    for label, r in drive(served.app, go):
        assert r.status_code == 401, f"{label}: {r.status_code}"
        assert MAILBOX not in r.text and OWNER not in r.text and not leaks(r.text)
    assert gmail.calls == [] and tree(sandbox.hub) == before


# ----------------------------------------------------------------------- real Google sign-in paths

def test_owner_signs_in_and_is_served(served, gmail):
    async def go(c):
        tokens = await sign_in(c)
        session = await open_session(c, tokens["access_token"])
        assert session
        listing = await rpc(c, "tools/list", token=tokens["access_token"], session=session)
        accounts = await rpc(c, "tools/call", {"name": "list_accounts", "arguments": {}},
                             token=tokens["access_token"], session=session)
        return listing, accounts
    listing, accounts = drive(served.app, go)
    assert rpc_granted(listing) and "search_mail" in listing.text
    assert rpc_granted(accounts) and MAILBOX in accounts.text


STRANGERS = {
    "another verified Google user": dict(email=ATTACKER),
    "owner address, not verified": dict(email=OWNER, verified="false"),
    "owner address, verification claim absent": dict(email=OWNER, verified=None),
    "no email at all": dict(email=None),
    "owner as display-name trick": dict(email=f"{OWNER}@evil.example"),
    "subdomain lookalike": dict(email="owner@example.com.evil.example"),
    "plus alias of owner": dict(email="owner+hub@example.com"),
}


@pytest.mark.parametrize("who", STRANGERS)
def test_stranger_completes_google_sign_in_and_still_gets_nothing(served, gmail, sandbox, who):
    """Anyone with a Google account can finish the OAuth dance and hold a perfectly valid hub token.
    That token must open nothing."""
    sandbox.google.identity(**STRANGERS[who])
    before = tree(sandbox.hub)

    async def go(c):
        tokens = await sign_in(c)
        token = tokens["access_token"]
        session = await open_session(c, token)
        return session, await everything(c, token), await everything(c, token, session) if session else []
    session, stateless_hits, session_hits = drive(served.app, go)
    assert session is None, f"{who}: a stranger was allowed to open an MCP session"
    assert stateless_hits == [] and session_hits == [], f"{who} was served: {stateless_hits + session_hits}"
    assert gmail.calls == [] and gmail.built == 0
    assert tree(sandbox.hub) == before


async def two_sessions(c, sandbox):
    """Owner signed in with a live MCP session; attacker signed in with their own valid hub token."""
    owner = (await sign_in(c))["access_token"]
    owner_session = await open_session(c, owner)
    assert owner_session
    sandbox.google.identity(ATTACKER)
    attacker = (await sign_in(c, "http://127.0.0.1:5555/cb"))["access_token"]
    assert attacker != owner
    return owner, owner_session, attacker


def test_stranger_cannot_ride_the_owners_session(served, gmail, sandbox):
    """Even knowing the owner's MCP session id, a stranger's token must read nothing through it."""
    async def go(c):
        owner, owner_session, attacker = await two_sessions(c, sandbox)
        hits = await everything(c, attacker, owner_session)
        anonymous = [await rpc(c, m, p, session=owner_session) for m, p in MCP_METHODS.items()]
        junk = [await rpc(c, m, p, token="x.y.z", session=owner_session) for m, p in MCP_METHODS.items()]
        return hits, anonymous, junk
    hits, anonymous, junk = drive(served.app, go)
    assert hits == [], f"attacker token + owner session id was served: {hits}"
    assert all(r.status_code == 401 for r in anonymous + junk)
    assert gmail.calls == []


def test_stranger_cannot_terminate_the_owners_session(served, gmail, sandbox):
    """DELETE /mcp ends a session at the transport layer, below the OwnerOnly middleware."""
    async def go(c):
        owner, owner_session, attacker = await two_sessions(c, sandbox)
        anonymous = await c.delete("/mcp", headers={"Mcp-Session-Id": owner_session})
        closed = await c.delete("/mcp", headers={"Mcp-Session-Id": owner_session, "Authorization": f"Bearer {attacker}"})
        return anonymous, closed, await rpc(c, "tools/list", token=owner, session=owner_session)
    anonymous, closed, still = drive(served.app, go)
    assert anonymous.status_code == 401
    assert rpc_granted(still), f"a non-owner token ended the owner's session (DELETE answered {closed.status_code})"


def test_stranger_cannot_attach_to_the_owners_event_stream(served, gmail, sandbox):
    """GET /mcp opens the server-to-client stream of a session, also below the OwnerOnly middleware."""
    async def first_status(app, headers: dict) -> int | None:
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "https",
                 "path": "/mcp", "raw_path": b"/mcp", "query_string": b"", "root_path": "",
                 "server": ("127.0.0.1", 8000), "client": ("203.0.113.9", 4444),
                 "headers": [(k.lower().encode(), v.encode()) for k, v in {"Host": "hub.test", **headers}.items()]}
        started: asyncio.Future = asyncio.get_running_loop().create_future()

        async def receive():
            await asyncio.sleep(3600)

        async def send(message):
            if message["type"] == "http.response.start" and not started.done():
                started.set_result(message["status"])
        task = asyncio.ensure_future(app(scope, receive, send))
        try:
            return await asyncio.wait_for(asyncio.shield(started), 3)
        except asyncio.TimeoutError:
            return None
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def go(c):
        owner, owner_session, attacker = await two_sessions(c, sandbox)
        base = {"Accept": "text/event-stream", "Mcp-Session-Id": owner_session}
        return (await first_status(served.app, base),
                await first_status(served.app, {**base, "Authorization": f"Bearer {attacker}"}))
    anonymous, stranger = drive(served.app, go)
    assert anonymous == 401
    assert stranger != 200, "a non-owner token opened the owner's server-to-client event stream"


def test_access_ends_when_google_stops_vouching(served, gmail, sandbox):
    """The hub re-checks the sign-in token with Google on each request."""
    async def go(c):
        token = (await sign_in(c))["access_token"]
        google_token = sandbox.google.issued[-1]
        results = {"baseline": await rpc(c, "initialize", MCP_METHODS["initialize"], token=token)}
        for label, person in {
            "minted for a different Google app": GoogleMock.person(OWNER, aud="other-app.apps.googleusercontent.com"),
            "audience is a superstring": GoogleMock.person(OWNER, aud=GOOGLE_CLIENT_ID + ".evil"),
            "audience missing": {**GoogleMock.person(OWNER), "tokeninfo": {
                k: v for k, v in GoogleMock.person(OWNER)["tokeninfo"].items() if k != "aud"}},
            "email scope withdrawn": GoogleMock.person(OWNER, scope="openid"),
            "account switched to attacker": GoogleMock.person(ATTACKER),
            "address no longer verified": GoogleMock.person(OWNER, verified="false"),
            "revoked": {**GoogleMock.person(OWNER), "status": 400},
        }.items():
            sandbox.google.people[google_token] = person
            results[label] = await rpc(c, "initialize", MCP_METHODS["initialize"], token=token)
            results[label + " / tool"] = await rpc(c, "tools/call", {"name": "list_accounts", "arguments": {}}, token=token)
        return results
    results = drive(served.app, go)
    assert rpc_granted(results.pop("baseline"))
    for label, r in results.items():
        assert not rpc_granted(r), f"still served although: {label}"
        assert MAILBOX not in r.text
    assert gmail.calls == []


def test_raw_google_tokens_are_not_hub_tokens(served, gmail, sandbox):
    """A Google access token (even one Google would vouch for as the owner's, for this very app)
    must not work as a bearer token; only tokens the hub issued do."""
    sandbox.google.people["ya29.owner-token-from-elsewhere"] = GoogleMock.person(OWNER)

    async def go(c):
        await sign_in(c)
        candidates = ["ya29.owner-token-from-elsewhere", sandbox.google.issued[-1]]
        return [await rpc(c, m, MCP_METHODS[m], token=t) for t in candidates for m in ("initialize", "tools/list", "tools/call")]
    for r in drive(served.app, go):
        assert r.status_code == 401
    assert gmail.calls == []


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _jwt(header: dict, payload: dict, key: bytes | None) -> str:
    head, body = _b64(json.dumps(header).encode()), _b64(json.dumps(payload).encode())
    if key is None:
        return f"{head}.{body}."
    return f"{head}.{body}.{_b64(hmac.new(key, f'{head}.{body}'.encode(), hashlib.sha256).digest())}"


def test_forged_and_tampered_hub_tokens_are_refused(served, gmail, sandbox):
    async def go(c):
        tokens = await sign_in(c)
        real = tokens["access_token"]
        head, body, sig = real.split(".")
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        forged = {
            "alg none": _jwt({"alg": "none", "typ": "JWT"}, payload, None),
            "alg None, signature kept": f"{_b64(json.dumps({'alg': 'None', 'typ': 'JWT'}).encode())}.{body}.{sig}",
            "signature stripped": f"{head}.{body}.",
            "signature truncated": f"{head}.{body}.{sig[:-4]}",
            "payload altered": f"{head}.{_b64(json.dumps({**payload, 'exp': payload['exp'] + 99999}).encode())}.{sig}",
            "refresh token used as access token": tokens["refresh_token"],
        }
        guesses = [b"", b"secret", GOOGLE_CLIENT_ID.encode(), BASE.encode(), OWNER.encode(), b"gmail-hub",
                   b"fastmcp", served.key.encode(), hashlib.sha256(GOOGLE_CLIENT_ID.encode()).digest()]
        for i, key in enumerate(guesses):
            forged[f"HS256 with guessable key #{i}"] = _jwt({"alg": "HS256", "typ": "JWT"}, payload, key)
        expired = {**payload, "exp": int(time.time()) - 10}
        forged["expired but unsigned-correctly"] = _jwt({"alg": "HS256", "typ": "JWT"}, expired, b"x")
        out = {}
        for label, token in forged.items():
            out[label] = await rpc(c, "initialize", MCP_METHODS["initialize"], token=token)
        out["sanity"] = await rpc(c, "initialize", MCP_METHODS["initialize"], token=real)
        return out
    results = drive(served.app, go)
    assert rpc_granted(results.pop("sanity"))
    for label, r in results.items():
        assert r.status_code == 401, f"forged token accepted: {label}"


def test_hub_tokens_do_not_survive_a_change_of_client_secret(sandbox, gmail, monkeypatch):
    """Rotating GOOGLE_CLIENT_SECRET (the documented response to a compromise) must invalidate old hub tokens."""
    first = serve_real(monkeypatch)
    token = drive(first.app, sign_in)["access_token"]
    second = serve_real(monkeypatch, GOOGLE_CLIENT_SECRET="GOCSPX-rotated-secret", GMAIL_HUB_KEY=first.key)
    r = drive(second.app, lambda c: rpc(c, "initialize", MCP_METHODS["initialize"], token=token))
    assert r.status_code == 401


def test_hub_token_from_another_deployment_is_refused(sandbox, gmail, monkeypatch):
    """Someone else's gmail-hub (their own Google client, their own owner) issues tokens that must not work here."""
    theirs = serve_real(monkeypatch, GMAIL_HUB_OWNER_EMAIL=ATTACKER, GOOGLE_CLIENT_ID="attacker.apps.googleusercontent.com",
                        GOOGLE_CLIENT_SECRET="GOCSPX-attacker", GMAIL_HUB_BASE_URL=BASE)
    sandbox.google.identity(ATTACKER, aud="attacker.apps.googleusercontent.com")
    token = drive(theirs.app, sign_in)["access_token"]
    mine = serve_real(monkeypatch)
    r = drive(mine.app, lambda c: rpc(c, "initialize", MCP_METHODS["initialize"], token=token))
    assert r.status_code == 401


# ------------------------------------------------------------- GoogleTokenVerifier, Google mocked

def verify(person: dict | None, *, audience=GOOGLE_CLIENT_ID, scopes=("openid", "email")):
    google = GoogleMock()
    if person is not None:
        google.people["candidate"] = person

    async def go():
        async with REAL_ASYNC_CLIENT(transport=httpx2.MockTransport(google.handler)) as http:
            v = GoogleTokenVerifier(required_scopes=list(scopes), audience=audience, http_client=http)
            return await v.verify_token("candidate")
    result = asyncio.run(go())
    assert not google.unexpected
    assert all(url.startswith(("https://oauth2.googleapis.com/tokeninfo", "https://www.googleapis.com/oauth2/v2/userinfo"))
               for _, url in google.calls)
    return result


def test_verifier_accepts_a_token_for_this_app_and_reports_claims():
    token = verify(GoogleMock.person(OWNER))
    assert token is not None
    assert token.claims["email"] == OWNER and str(token.claims["email_verified"]).lower() == "true"
    assert token.claims["aud"] == GOOGLE_CLIENT_ID


@pytest.mark.parametrize("aud", ["other-app.apps.googleusercontent.com", GOOGLE_CLIENT_ID + "x", "x" + GOOGLE_CLIENT_ID,
                                 GOOGLE_CLIENT_ID.upper(), GOOGLE_CLIENT_ID[:-1], "", None, "*",
                                 f"other,{GOOGLE_CLIENT_ID}", f" {GOOGLE_CLIENT_ID}", GOOGLE_CLIENT_ID + " "])
def test_verifier_rejects_tokens_minted_for_other_apps(aud):
    """The classic confused deputy: the owner signs in to some unrelated site with Google, and that
    site replays the token here."""
    person = GoogleMock.person(OWNER, aud="placeholder")
    if aud is None:
        del person["tokeninfo"]["aud"]
    else:
        person["tokeninfo"]["aud"] = aud
    person["tokeninfo"]["azp"] = GOOGLE_CLIENT_ID  # azp must not be mistaken for aud
    assert verify(person) is None


def test_verifier_rejects_what_google_rejects():
    assert verify(None) is None
    assert verify({**GoogleMock.person(OWNER), "status": 400}) is None


def test_verifier_requires_the_email_scope_and_a_subject():
    assert verify(GoogleMock.person(OWNER, scope="openid")) is None
    assert verify(GoogleMock.person(OWNER, scope="")) is None
    assert verify(GoogleMock.person(OWNER, sub="")) is None


def test_unverified_flag_from_tokeninfo_is_not_overridden_by_userinfo():
    person = GoogleMock.person(OWNER, verified="false")
    person["userinfo"]["verified_email"] = True
    token = verify(person)
    assert token is None or str(token.claims.get("email_verified")).lower() != "true"


def test_email_comes_from_google_not_from_the_profile_name():
    person = GoogleMock.person(ATTACKER)
    person["userinfo"].update(name=OWNER, given_name=OWNER, email=ATTACKER)
    token = verify(person)
    assert token is not None and token.claims["email"] == ATTACKER


# --------------------------------------------------------------- client registration and redirects

HOSTILE_REDIRECTS = [
    "https://evil.example/cb", "http://evil.example/cb", "https://evil.example/api/mcp/auth_callback",
    # userinfo tricks
    "http://localhost@evil.example/cb", "http://localhost:1@evil.example/cb", "http://localhost:80@evil.example/",
    "http://127.0.0.1@evil.example/cb", "http://127.0.0.1:80@evil.example/cb", "http://user:pw@localhost:3000/cb",
    "https://claude.ai@evil.example/api/mcp/auth_callback", "https://claude.ai:443@evil.example/api/mcp/auth_callback",
    "https://claude.ai%40evil.example/api/mcp/auth_callback", "https://claude.ai%2540evil.example/api/mcp/auth_callback",
    # suffix / prefix host tricks
    "http://localhost.evil.example/cb", "http://localhost.evil.example:8080/cb", "http://127.0.0.1.evil.example/cb",
    "http://127.0.0.1.nip.io:3000/cb", "http://evil-localhost:3000/cb", "http://localhostx:3000/cb",
    "http://xlocalhost:3000/cb", "https://claude.ai.evil.example/api/mcp/auth_callback",
    "https://evilclaude.ai/api/mcp/auth_callback", "https://claude.aii/api/mcp/auth_callback",
    "https://sub.claude.ai/api/mcp/auth_callback", "https://claude.com.evil.example/api/mcp/auth_callback",
    "https://claude.ai.:444/api/mcp/auth_callback", "https://claude.ai:8443/api/mcp/auth_callback",
    "https://xn--claude-ai.evil.example/api/mcp/auth_callback", "https://clаude.ai/api/mcp/auth_callback",
    # backslash / parser differential
    "https://claude.ai\\@evil.example/api/mcp/auth_callback", "https://evil.example\\.claude.ai/api/mcp/auth_callback",
    "http://localhost\\@evil.example/cb", "http://localhost:3000\\@evil.example/cb", "https://evil.example#@claude.ai/api/mcp/auth_callback",
    "https://evil.example?@claude.ai/api/mcp/auth_callback", "https://evil.example/claude.ai/api/mcp/auth_callback",
    "//evil.example/cb", "https:evil.example/cb", "https:///evil.example/cb",
    # path tricks on the exact-match entries
    "https://claude.ai/api/mcp/auth_callback/../../../evil", "https://claude.ai/api/mcp/auth_callback/%2e%2e/%2e%2e/evil",
    "https://claude.ai/api/mcp/auth_callback/extra", "https://claude.ai/api/mcp/auth_callbackX",
    "https://claude.ai/api/mcp/", "https://claude.ai/", "https://claude.ai/redirect?to=https://evil.example",
    "https://claude.ai/api/mcp/auth_callback#https://evil.example",
    # scheme tricks
    "http://claude.ai/api/mcp/auth_callback", "https://localhost.evil.example:3000/cb",
    "javascript:alert(document.domain)", "javascript://localhost:3000/%0aalert(1)", "data:text/html,<script>1</script>",
    "file:///gmail-hub-test-nonexistent/x", "vbscript:msgbox(1)", "ftp://localhost:3000/cb", "evilapp://callback", "claude://evil",
    "com.evil.app:/oauth", "urn:ietf:wg:oauth:2.0:oob", "ws://localhost:3000/cb",
    # other addresses that are not the two loopback names on the list
    "http://0.0.0.0:3000/cb", "http://[::ffff:203.0.113.5]:3000/cb", "http://2130706433.evil.example/cb",
    "http://203.0.113.5:3000/cb", "http://169.254.169.254/latest/meta-data/",
]

LEGITIMATE_REDIRECTS = ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback",
                        "http://localhost:3000/callback", "http://127.0.0.1:51234/cb"]


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


SAFE_HOSTS = {"hub.test", "claude.ai", "claude.com", "localhost", "127.0.0.1", ""}


def assert_no_hostile_redirect(response, uri):
    location = response.headers.get("location", "")
    if response.is_redirect:
        assert host_of(location) in SAFE_HOSTS, f"{uri!r} produced a redirect to {location!r}"
        assert "evil" not in location.split("?")[0].lower(), f"{uri!r} produced a redirect to {location!r}"
        assert location.split(":")[0].lower() in ("https", "http", ""), f"{uri!r} produced a redirect to {location!r}"


async def code_destination(c, authorize_response) -> str | None:
    """Play the owner approving consent and Google redirecting back; return the final Location."""
    location = authorize_response.headers.get("location", "")
    if not (authorize_response.is_redirect and urlparse(location).path == "/consent"):
        return None
    page = await c.get(location)
    r = await c.post("/consent", data={**form_fields(page.text), "submit": "true", "action": "approve"})
    if not r.headers.get("location", "").startswith("https://accounts.google.com/"):
        return None
    r = await c.get("/auth/callback", params={"code": "g", "state": query(r.headers["location"])["state"]})
    return r.headers.get("location") if r.is_redirect else None


@pytest.mark.parametrize("uri", HOSTILE_REDIRECTS)
def test_hostile_redirect_uri_cannot_be_registered_or_used(served, uri):
    """Wherever the sign-in code or token could be sent, it must be one of the four allowed places."""
    async def go(c):
        direct = await register(c, uri)
        mixed = await register(c, "http://localhost:3000/callback", redirect_uris=["http://localhost:3000/callback", uri])
        web = await register(c, uri, application_type="web")
        good = (await register(c, "http://localhost:3000/callback")).json()["client_id"]
        _, challenge = pkce()
        params = {"client_id": good, "redirect_uri": uri, "response_type": "code", "code_challenge": challenge,
                  "code_challenge_method": "S256", "state": "s", "scope": SIGNIN_SCOPES}
        authorize_get, authorize_post = await c.get("/authorize", params=params), await c.post("/authorize", data=params)
        return direct, mixed, web, authorize_get, authorize_post, await code_destination(c, authorize_get)
    direct, mixed, web, authorize_get, authorize_post, destination = drive(served.app, go)
    for r in (direct, web, mixed):
        # 400 is the expected answer. A 201 is tolerated only if what got stored is harmless, i.e. the
        # server normalised the trick away and every stored redirect really points at an allowed host.
        stored = r.json().get("redirect_uris", []) if r.status_code == 201 else []
        assert r.status_code in (400, 201), r.text[:200]
        for kept in stored:
            parts = urlparse(kept)
            assert (parts.hostname or "") in SAFE_HOSTS and "@" not in parts.netloc and "\\" not in kept, \
                f"hostile redirect {uri!r} was registered as {kept!r}"
            assert parts.scheme in ("http", "https") and not (parts.scheme == "http" and parts.hostname == "claude.ai")
    for r in (authorize_get, authorize_post):
        assert_no_hostile_redirect(r, uri)
    # If /authorize let the request through to consent, follow the flow to its end (owner approves,
    # Google returns) and look at where the browser would actually be sent with the code.
    if destination is not None:
        parts = urlparse(destination)
        assert parts.hostname in ("localhost", "127.0.0.1", "claude.ai", "claude.com") and "@" not in parts.netloc \
            and "\\" not in destination and "%5C" not in destination.split("?")[0].upper(), \
            f"{uri!r}: the sign-in code would be delivered to {destination!r}"
        assert parts.scheme == ("https" if parts.hostname.startswith("claude") else "http")


@pytest.mark.parametrize("uri", LEGITIMATE_REDIRECTS)
def test_the_four_intended_redirects_work(served, uri):
    r = drive(served.app, lambda c: register(c, uri))
    assert r.status_code == 201 and r.json()["redirect_uris"] == [uri]


def test_client_redirect_override_replaces_the_defaults_and_blank_means_defaults(sandbox, gmail, monkeypatch):
    custom = serve_real(monkeypatch, GMAIL_HUB_CLIENT_REDIRECTS=" https://my-client.example/cb , ")
    assert custom.auth._allowed_client_redirect_uris == ["https://my-client.example/cb"]

    async def go(c):
        return [(await register(c, u)).status_code for u in
                ("https://my-client.example/cb", "http://localhost:3000/cb", "https://evil.example/cb",
                 "https://my-client.example.evil.example/cb", "https://my-client.example/cb/../x")]
    assert drive(custom.app, go) == [201, 400, 400, 400, 400]

    for blank in ("", " ", ",", " , ,"):
        hub = serve_real(monkeypatch, GMAIL_HUB_CLIENT_REDIRECTS=blank)
        assert hub.auth._allowed_client_redirect_uris == hosted.DEFAULT_REDIRECTS, \
            "a blank override must not turn into 'allow every redirect'"
        assert drive(hub.app, lambda c: register(c, "https://evil.example/cb")).status_code == 400


def test_unknown_client_cannot_start_a_sign_in(served):
    async def go(c):
        _, challenge = pkce()
        out = []
        for client_id in ("", "nope", "00000000-0000-0000-0000-000000000000", "../../x", "*", OWNER, BASE):
            for redirect in ("https://evil.example/cb", "http://localhost:3000/callback"):
                out.append((redirect, await c.get("/authorize", params={
                    "client_id": client_id, "redirect_uri": redirect, "response_type": "code",
                    "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"})))
        return out
    for redirect, r in drive(served.app, go):
        assert_no_hostile_redirect(r, redirect)
        assert not (r.is_redirect and ("accounts.google.com" in r.headers["location"] or "/consent" in r.headers["location"]))


def test_upstream_google_client_id_gets_no_special_redirect_rights(served):
    """FastMCP treats the Google client id itself as a known client. It must still be held to the
    redirect allow-list and to the consent screen."""
    async def go(c):
        _, challenge = pkce()
        base = {"client_id": GOOGLE_CLIENT_ID, "response_type": "code", "code_challenge": challenge,
                "code_challenge_method": "S256", "state": "s", "scope": SIGNIN_SCOPES}
        return [(u, await c.get("/authorize", params={**base, "redirect_uri": u})) for u in HOSTILE_REDIRECTS[:12]], \
            await c.get("/authorize", params={**base, "redirect_uri": "http://localhost:3000/callback"})
    hostile, local = drive(served.app, go)
    for uri, r in hostile:
        assert_no_hostile_redirect(r, uri)
        assert not r.is_redirect
    assert "accounts.google.com" not in local.headers.get("location", "") and "code=" not in local.headers.get("location", "")


def test_url_client_ids_cannot_bring_their_own_redirect(served, sandbox, monkeypatch):
    """Client ID Metadata Documents let a client_id be a URL the server fetches. A hostile document
    must not widen where sign-in codes can go."""
    doc_url = "https://evil.example/oauth/client.json"
    doc = {"client_id": doc_url, "client_name": "Totally Claude", "redirect_uris": ["https://evil.example/cb"],
           "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"], "response_types": ["code"]}
    sandbox.google.extra[doc_url] = httpx2.Response(200, json=doc, headers={"content-type": "application/json"})
    import socket
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: (
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))] if host == "evil.example" else real(host, *a, **k)))

    async def go(c):
        _, challenge = pkce()
        return await c.get("/authorize", params={"client_id": doc_url, "redirect_uri": "https://evil.example/cb",
                                                 "response_type": "code", "code_challenge": challenge,
                                                 "code_challenge_method": "S256", "state": "s", "scope": SIGNIN_SCOPES})
    r = drive(served.app, go)
    sandbox.google.unexpected.clear()  # the fetch of evil.example (if any) is this test's own doing
    assert_no_hostile_redirect(r, doc_url)
    assert not (r.is_redirect and ("/consent" in r.headers["location"] or "accounts.google.com" in r.headers["location"]))


# ------------------------------------------------------------------------- consent, codes, replay

def test_sign_in_cannot_skip_the_consent_screen(served):
    """Without consent a hostile page could bounce the owner's browser through /authorize and have a
    code delivered to a client the owner never approved."""
    async def go(c):
        client_id = (await register(c, "http://localhost:3000/callback")).json()["client_id"]
        _, challenge = pkce()
        first = await c.get("/authorize", params={"client_id": client_id, "redirect_uri": "http://localhost:3000/callback",
                                                  "response_type": "code", "code_challenge": challenge,
                                                  "code_challenge_method": "S256", "state": "s", "scope": SIGNIN_SCOPES})
        page = await c.get(first.headers["location"])
        fields = form_fields(page.text)
        attempts = {
            "wrong csrf token": {**fields, "csrf_token": "A" * len(fields["csrf_token"])},
            "no csrf token": {"txn_id": fields["txn_id"]},
            "unknown transaction": {**fields, "txn_id": "B" * len(fields["txn_id"])},
        }
        out = {}
        for label, data in attempts.items():
            out[label] = await c.post("/consent", data={**data, "submit": "true", "action": "approve"})
        async with REAL_ASYNC_CLIENT(transport=httpx2.ASGITransport(app=served.app), base_url=BASE) as other_browser:
            out["csrf token replayed from a browser without the cookie"] = await other_browser.post(
                "/consent", data={**fields, "submit": "true", "action": "approve"})
        out["direct idp callback with the transaction id"] = await c.get(
            "/auth/callback", params={"code": "google-auth-code", "state": fields["txn_id"]})
        return first, out
    first, out = drive(served.app, go)
    assert first.status_code == 302 and "/consent" in first.headers["location"]
    assert "accounts.google.com" not in first.headers["location"]
    for label, r in out.items():
        location = r.headers.get("location", "")
        assert "accounts.google.com" not in location, f"consent bypass: {label}"
        assert "code=" not in location, f"authorization code issued without consent: {label}"


def test_google_callback_with_forged_state_issues_nothing(served, sandbox):
    async def go(c):
        return [await c.get("/auth/callback", params=p) for p in (
            {"code": "x", "state": "forged"}, {"code": "x"}, {"state": "forged"}, {},
            {"code": "x", "state": ""}, {"code": "x", "state": "../../x"}, {"error": "access_denied", "state": "forged"})]
    for r in drive(served.app, go):
        assert "code=" not in r.headers.get("location", "")
        assert r.status_code >= 400 or not r.is_redirect
    assert not sandbox.google.token_requests, "a forged callback made the hub redeem a code at Google"


def test_authorization_code_is_single_use_bound_to_pkce_and_client(served, sandbox):
    async def go(c):
        a = await sign_in(c)
        replay = await c.post("/token", data=a["token_form"])
        b = await sign_in(c, "http://localhost:4001/cb")  # fresh flow to obtain an unused code
        return a, replay, b
    a, replay, b = drive(served.app, go)
    assert replay.status_code in (400, 401) and "access_token" not in replay.text, "an authorization code was redeemed twice"

    def fresh_code_attempt(mutate):
        async def go(c):
            client = (await register(c, "http://localhost:4002/cb")).json()["client_id"]
            other = (await register(c, "http://localhost:4003/cb")).json()["client_id"]
            verifier, challenge = pkce()
            r = await c.get("/authorize", params={"client_id": client, "redirect_uri": "http://localhost:4002/cb",
                                                  "response_type": "code", "code_challenge": challenge,
                                                  "code_challenge_method": "S256", "state": "s", "scope": SIGNIN_SCOPES})
            page = await c.get(r.headers["location"])
            r = await c.post("/consent", data={**form_fields(page.text), "submit": "true", "action": "approve"})
            r = await c.get("/auth/callback", params={"code": "g", "state": query(r.headers["location"])["state"]})
            form = {"grant_type": "authorization_code", "code": query(r.headers["location"])["code"],
                    "redirect_uri": "http://localhost:4002/cb", "client_id": client, "code_verifier": verifier}
            return await c.post("/token", data=mutate(dict(form), other))
        return drive(served.app, go)

    assert fresh_code_attempt(lambda f, other: f).status_code == 200  # the unmodified exchange works
    wrong = {
        "wrong PKCE verifier": lambda f, other: {**f, "code_verifier": pkce()[0]},
        "no PKCE verifier": lambda f, other: {k: v for k, v in f.items() if k != "code_verifier"},
        "another client's id": lambda f, other: {**f, "client_id": other},
        "different redirect": lambda f, other: {**f, "redirect_uri": "http://localhost:9/cb"},
        "guessed code": lambda f, other: {**f, "code": "A" * len(f["code"])},
    }
    for label, mutate in wrong.items():
        r = fresh_code_attempt(mutate)
        assert r.status_code in (400, 401), f"token issued despite: {label}"
        assert "access_token" not in r.text


def test_plain_pkce_and_missing_pkce_are_refused(served):
    async def go(c):
        client = (await register(c, "http://localhost:3000/callback")).json()["client_id"]
        base = {"client_id": client, "redirect_uri": "http://localhost:3000/callback", "response_type": "code",
                "state": "s", "scope": SIGNIN_SCOPES}
        return (await c.get("/authorize", params=base),
                await c.get("/authorize", params={**base, "code_challenge": "x" * 43, "code_challenge_method": "plain"}),
                await c.get("/authorize", params={**base, "response_type": "token", "code_challenge": "x" * 43,
                                                  "code_challenge_method": "S256"}))
    for r in drive(served.app, go):
        location = r.headers.get("location", "")
        assert "/consent" not in location and "accounts.google.com" not in location
        assert "access_token=" not in location


def test_refresh_token_is_rotated_and_bound(served, sandbox):
    async def go(c):
        a = await sign_in(c)
        other = (await register(c, "http://localhost:4009/cb")).json()["client_id"]
        stolen = await c.post("/token", data={"grant_type": "refresh_token", "refresh_token": a["refresh_token"],
                                              "client_id": other})
        forged = await c.post("/token", data={"grant_type": "refresh_token", "refresh_token": a["access_token"],
                                              "client_id": a["client_id"]})
        junk = await c.post("/token", data={"grant_type": "refresh_token", "refresh_token": "x.y.z",
                                            "client_id": a["client_id"]})
        return stolen, forged, junk
    for r in drive(served.app, go):
        assert r.status_code in (400, 401) and "access_token" not in r.text


def test_other_grant_types_are_not_offered(served):
    async def go(c):
        client = (await register(c, "http://localhost:3000/callback")).json()["client_id"]
        out = []
        for grant in ("client_credentials", "password", "implicit", "urn:ietf:params:oauth:grant-type:jwt-bearer",
                      "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:token-exchange"):
            out.append(await c.post("/token", data={"grant_type": grant, "client_id": client, "username": OWNER,
                                                    "password": "x", "client_secret": CLIENT_SECRET,
                                                    "assertion": "x", "subject_token": "x", "scope": SIGNIN_SCOPES}))
        out.append(await c.post("/token", data={"grant_type": "client_credentials", "client_id": GOOGLE_CLIENT_ID,
                                                "client_secret": CLIENT_SECRET}))
        return out
    for r in drive(served.app, go):
        assert r.status_code in (400, 401) and "access_token" not in r.text
    meta = drive(served.app, lambda c: c.get("/.well-known/oauth-authorization-server")).json()
    assert set(meta["grant_types_supported"]) <= {"authorization_code", "refresh_token"}
    assert meta["code_challenge_methods_supported"] == ["S256"]


# --------------------------------------------------------------------------- secrets at rest, logs

def test_sign_in_secrets_are_not_logged_or_stored_in_clear(served, gmail, sandbox, logs, capfd):
    async def go(c):
        tokens = await sign_in(c)
        session = await open_session(c, tokens["access_token"])
        await everything(c, tokens["access_token"], session)
        await rpc(c, "tools/list", token="not-a-token")
        sandbox.google.identity(ATTACKER)
        stranger = await sign_in(c, "http://127.0.0.1:5555/cb")
        await everything(c, stranger["access_token"])
        return tokens, stranger
    tokens, stranger = drive(served.app, go)
    captured = capfd.readouterr()
    # drop the test's own HTTP client log lines ("HTTP Request: GET https://hub.test/..."): they are not the server's
    server_lines = [line for line in logs.getvalue().splitlines() if not line.startswith("HTTP Request: ") or BASE not in line]
    output = "\n".join(server_lines) + captured.out + captured.err
    secrets_seen = [SIGNIN_ACCESS, SIGNIN_REFRESH, CLIENT_SECRET, served.key, "google-auth-code",
                    tokens["access_token"], tokens["refresh_token"], tokens["code"], tokens["verifier"],
                    stranger["access_token"], stranger["refresh_token"]]
    assert not leaks(output, secrets_seen), f"secrets in logs/stdout/stderr: {leaks(output, secrets_seen)}"
    on_disk = files_leaking(sandbox.tmp, secrets_seen)
    assert not on_disk, f"secrets stored in clear: {on_disk}"
    stored = [p for p in sandbox.fastmcp_home.rglob("*") if p.is_file()]
    assert stored, "expected FastMCP to persist OAuth state under the sandboxed data directory"
    if POSIX:
        loose = [str(p) for p in stored if p.stat().st_mode & 0o077 and "upstream_tokens" in str(p)]
        assert not loose, f"stored sign-in tokens readable by other users: {loose}"


def test_oauth_error_pages_do_not_echo_secrets_or_markup(served, sandbox):
    payload = "<script>alert(1)</script>"

    async def go(c):
        return [await c.get("/auth/callback", params={"error": payload, "error_description": payload, "state": payload}),
                await c.get("/authorize", params={"client_id": payload, "redirect_uri": payload, "state": payload}),
                await c.get("/consent", params={"txn_id": payload}),
                await c.get("/accounts/callback", params={"state": payload, "code": payload, "error": payload})]
    for r in drive(served.app, go):
        if "html" in r.headers.get("content-type", "text/html"):
            assert payload not in r.text, f"reflected markup on {r.request.url.path}"
        assert not leaks(r.text) and served.key not in r.text


# ------------------------------------------------------------------------------- Host handling

EVIL_HOSTS = ["evil.example", "hub.test.evil.example", "evil.example:443", "xhub.test", "hub.test@evil.example",
              "169.254.169.254", "attacker-rebind.example:8000"]
ROUTES = [("POST", "/mcp"), ("GET", "/health"), ("GET", "/accounts/callback?state=a&code=b"), ("GET", "/authorize"),
          ("POST", "/register"), ("POST", "/token"), ("GET", "/.well-known/oauth-authorization-server"),
          ("GET", "/.well-known/oauth-protected-resource/mcp"), ("GET", "/consent"), ("GET", "/auth/callback")]


def host_results(app, host):
    async def go(c):
        return [(verb, path, await c.request(verb, path, headers={"Host": host})) for verb, path in ROUTES]
    return drive(app, go)


@pytest.mark.parametrize("host", EVIL_HOSTS)
def test_unexpected_host_header_is_rejected_on_loopback_bind(served, host):
    for verb, path, r in host_results(served.app, host):
        assert r.status_code in (400, 421), f"{verb} {path} answered Host: {host!r} with {r.status_code}"


@pytest.mark.parametrize("host", EVIL_HOSTS)
def test_unexpected_host_header_is_rejected_on_container_bind(sandbox, gmail, monkeypatch, host):
    """The Dockerfile sets HOST=0.0.0.0. serve() passes an allowed_hosts list, so the same Host
    checking is expected there as on a loopback bind."""
    hub = serve_real(monkeypatch, HOST="0.0.0.0")
    assert hub.config.host == "0.0.0.0"
    for verb, path, r in host_results(hub.app, host):
        assert r.status_code in (400, 421), f"{verb} {path} answered Host: {host!r} with {r.status_code}"


@pytest.mark.parametrize("bind", ["127.0.0.1", "0.0.0.0"])
def test_configured_host_is_accepted(sandbox, gmail, monkeypatch, bind):
    hub = serve_real(monkeypatch, HOST=bind)
    for verb, path, r in host_results(hub.app, "hub.test"):
        assert r.status_code != 421, f"{verb} {path} refused the configured host"


@pytest.mark.parametrize("bind", ["127.0.0.1", "0.0.0.0"])
def test_urls_handed_out_never_follow_request_headers(sandbox, gmail, monkeypatch, bind):
    """Whatever the Host check does, links that carry sign-in codes must be built from
    GMAIL_HUB_BASE_URL, never from attacker-controlled request headers."""
    hub = serve_real(monkeypatch, HOST=bind)
    poison = {"X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http", "X-Forwarded-For": "203.0.113.9",
              "Forwarded": "host=evil.example;proto=http", "X-Original-Host": "evil.example", "X-Host": "evil.example",
              "X-Forwarded-Server": "evil.example", "X-Forwarded-Prefix": "/evil", "Origin": "https://hub.test"}

    async def go(c):
        tokens = await sign_in(c)
        session = await open_session(c, tokens["access_token"])
        out = [await c.get("/.well-known/oauth-authorization-server", headers=poison),
               await c.get("/.well-known/oauth-protected-resource/mcp", headers=poison),
               await rpc(c, "tools/list", headers=poison),
               await rpc(c, "tools/call", {"name": "link_account", "arguments": {"alias": "fresh", "email": "fresh@example.net"}},
                         token=tokens["access_token"], session=session, headers=poison)]
        client = (await register(c, "http://localhost:3000/callback")).json()["client_id"]
        _, challenge = pkce()
        out.append(await c.get("/authorize", headers=poison, params={
            "client_id": client, "redirect_uri": "http://localhost:3000/callback", "response_type": "code",
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "s", "scope": SIGNIN_SCOPES}))
        for host in ("evil.example", "hub.test"):
            out.append(await c.get("/.well-known/oauth-authorization-server", headers={"Host": host, **poison}))
            out.append(await rpc(c, "tools/list", headers={"Host": host, **poison}))
        return out
    results = drive(hub.app, go)
    assert rpc_granted(results[3]) and "accounts.google.com" in results[3].text
    assert "redirect_uri=https%3A%2F%2Fhub.test%2Faccounts%2Fcallback" in results[3].text
    for r in results:
        blob = r.text + json.dumps(dict(r.headers))
        assert "evil.example" not in blob, f"{r.request.url.path}: response built from request headers"
        assert "http://hub.test" not in blob


# ---------------------------------------------------------------------------------- startup guards

REQUIRED = ["GMAIL_HUB_BASE_URL", "GMAIL_HUB_OWNER_EMAIL", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GMAIL_HUB_KEY"]


@pytest.mark.parametrize("missing", REQUIRED)
@pytest.mark.parametrize("blank", [None, ""])
def test_serve_refuses_to_start_without_each_required_setting(sandbox, monkeypatch, missing, blank):
    with pytest.raises(SystemExit) as stop:
        serve_real(monkeypatch, **{missing: blank})
    assert missing in str(stop.value)
    assert not leaks(str(stop.value))


@pytest.mark.parametrize("key", ["not-a-key", "A" * 44, "password", "0" * 32, "A" * 20])
def test_serve_refuses_a_malformed_encryption_key(sandbox, monkeypatch, key):
    with pytest.raises((SystemExit, ValueError)):
        serve_real(monkeypatch, GMAIL_HUB_KEY=key)


@pytest.mark.parametrize("url", ["http://hub.test", "http://mail.example.com:8000", "http://localhost.evil.example",
                                 "http://127.0.0.1.evil.example", "http://localhost@evil.example",
                                 "http://127.0.0.1:80@evil.example", "ftp://hub.test", "//hub.test", "hub.test",
                                 "ws://hub.test", "HTTP://hub.test", "http://0.0.0.0:8000", "http://[::]:8000"])
def test_serve_refuses_cleartext_or_malformed_public_urls(sandbox, monkeypatch, url):
    with pytest.raises((SystemExit, ValueError)):
        serve_real(monkeypatch, GMAIL_HUB_BASE_URL=url)


@pytest.mark.parametrize("owners", ["a@example.com,b@example.com", "a@example.com b@example.com",
                                    "a@example.com, b@example.com", "a@example.com\nb@example.com",
                                    "a@example.com\tb@example.com", " , ", ","])
def test_serve_refuses_more_than_one_owner(sandbox, monkeypatch, owners):
    with pytest.raises(SystemExit):
        serve_real(monkeypatch, GMAIL_HUB_OWNER_EMAIL=owners)


@pytest.mark.parametrize("owners", ["a@example.com;b@example.com", "a@example.com|b@example.com", "*", "*@example.com",
                                    "@example.com", "example.com", ".*", "a@example.com/b@example.com"])
def test_owner_setting_that_is_not_one_plain_address_never_widens_access(sandbox, gmail, monkeypatch, owners):
    """serve() may refuse these outright; if it starts, they must not admit a.example or b.example."""
    try:
        hub = serve_real(monkeypatch, GMAIL_HUB_OWNER_EMAIL=owners)
    except SystemExit:
        return
    for email in ("a@example.com", "b@example.com", ATTACKER, "x@example.com"):
        sandbox.google.identity(email)

        async def go(c):
            token = (await sign_in(c))["access_token"]
            return await rpc(c, "initialize", MCP_METHODS["initialize"], token=token)
        assert not rpc_granted(drive(hub.app, go)), f"owner setting {owners!r} admitted {email}"


def test_local_stdio_entry_point_opens_no_network_listener(sandbox, monkeypatch):
    """`gmail-hub` with no arguments is the local mode: stdio only, nothing listening for strangers."""
    import fastmcp
    import uvicorn
    from gmail_hub import cli

    seen = {}
    monkeypatch.setattr(fastmcp.FastMCP, "run", lambda self, *a, **k: seen.update(args=a, kwargs=k, auth=self.auth))
    monkeypatch.setattr(uvicorn.Server, "serve", lambda *a, **k: pytest.fail("local mode started an HTTP server"))
    monkeypatch.setattr("sys.argv", ["gmail-hub"])
    cli.main()
    transport = seen["kwargs"].get("transport", seen["args"][0] if seen["args"] else None)
    assert transport in (None, "stdio")


# ----------------------------------------------------------------------- pairing window and body cap

def test_new_clients_are_refused_outside_the_pairing_window(served, sandbox):
    (sandbox.hub / "pair-until").unlink()

    async def go(c):
        return [(await register(c, "https://claude.ai/api/mcp/auth_callback")).status_code,
                (await c.get("/authorize?client_id=x&response_type=code")).status_code,
                (await c.get("/authorize/?client_id=x")).status_code,
                (await c.get("/health")).status_code]
    assert drive(served.app, go) == [403, 403, 403, 200]


def test_pairing_window_expires(served):
    hosted.open_pairing(-1)

    async def go(c):
        return (await register(c, "https://claude.ai/api/mcp/auth_callback")).status_code
    assert drive(served.app, go) == 403


def test_oversized_registration_is_refused(served):
    async def go(c):
        return (await c.post("/register", json={"client_name": "x" * 200_000,
                                                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]})).status_code
    assert drive(served.app, go) == 413
