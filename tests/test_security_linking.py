"""Account linking: the only way a mailbox token gets into the hub, so the only way a wrong one could.

Hosted mode: link_account tool + the unauthenticated /accounts/callback route.
Local mode:  linking.start() + its one-shot loopback listener (real sockets on 127.0.0.1).

The Google token exchange runs through the real google-auth-oauthlib Flow; only the HTTP adapter
underneath `requests` is replaced, so what is sent to Google (code, PKCE verifier, redirect) is checked.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
import time
import wsgiref.simple_server
from urllib.parse import parse_qs, quote, urlparse

import httpx2
import pytest
import requests
from cryptography.fernet import Fernet

from gmail_hub import hosted, linking, store
from test_security_util import (ACCESS, ATTACKER, BAD_ALIASES, BASE, CANARIES, CLIENT_SECRET, GOOGLE_CLIENT_ID, OWNER, POSIX,
                                REFRESH, at, drive, files_leaking, gmail, leaks, local_call, logs, parse_rpc, rpc,
                                rpc_granted, sandbox, seed, static_hosted, tree)

MAILBOX = "private-mailbox-7731@example.net"
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.modify"

class TokenEndpoint:
    """Google's token endpoint as seen by `requests` (used by google-auth-oauthlib and google-auth)."""

    def __init__(self):
        self.requests: list[dict] = []
        self.status = 200
        self.body: dict | str = {"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3600,
                                 "token_type": "Bearer", "scope": GMAIL_SCOPE}
        self.other: list[str] = []

    def send(self, adapter, request, **kwargs):
        response = requests.Response()
        response.request, response.url = request, request.url
        response.headers["Content-Type"] = "application/json"
        if request.url.split("?")[0] != "https://oauth2.googleapis.com/token":
            self.other.append(request.url)
            response.status_code, response._content = 599, b"blocked by test sandbox"
            return response
        body = request.body.decode() if isinstance(request.body, bytes) else (request.body or "")
        self.requests.append({k: v[0] for k, v in parse_qs(body).items()} | {
            "_authorization": request.headers.get("Authorization", "")})
        response.status_code = self.status
        response._content = (self.body if isinstance(self.body, str) else json.dumps(self.body)).encode()
        return response


@pytest.fixture
def google_token(sandbox, monkeypatch):
    endpoint = TokenEndpoint()
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", lambda self, request, **kw: endpoint.send(self, request, **kw))
    yield endpoint
    assert not endpoint.other, f"linking contacted unexpected URLs: {endpoint.other}"


def s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


def q(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}


# ======================================================================================== hosted

@pytest.fixture
def hub(sandbox, gmail, google_token, monkeypatch):
    monkeypatch.setenv("GMAIL_HUB_KEY", Fernet.generate_key().decode())
    CURRENT["gmail"] = gmail
    return static_hosted()


CURRENT: dict = {}


def link_args(alias: str) -> dict:
    return {"alias": alias, "email": CURRENT["gmail"].email}  # a link only works for the address it names


async def link(c, alias: str, token: str = "owner-token") -> dict:
    r = await rpc(c, "tools/call", {"name": "link_account", "arguments": link_args(alias)}, token=token)
    assert rpc_granted(r), r.text
    out = parse_rpc(r)["result"]["structuredContent"]
    return {**out, **q(out["url"]), "raw": r.text}


async def callback(c, **params):
    return await c.get("/accounts/callback", params=params)


def stored_email(alias: str) -> str | None:
    try:
        return store.load(alias)["email"]
    except ValueError:
        return None


def test_link_url_is_well_formed_and_carries_no_secret(hub, google_token):
    async def go(c):
        return [await link(c, f"acct{i}") for i in range(40)]
    links = drive(hub, go)
    first = links[0]
    url = urlparse(first["url"])
    assert (url.scheme, url.netloc, url.path) == ("https", "accounts.google.com", "/o/oauth2/v2/auth")
    assert first["redirect_uri"] == f"{BASE}/accounts/callback"
    assert first["client_id"] == GOOGLE_CLIENT_ID and first["response_type"] == "code"
    assert first["scope"].split() == [GMAIL_SCOPE], "linking must ask for the Gmail scope and nothing more"
    assert first["code_challenge_method"] == "S256" and len(first["code_challenge"]) >= 43
    assert first["access_type"] == "offline"
    states = [item["state"] for item in links]
    assert len(set(states)) == len(states) and all(len(s) >= 43 for s in states), "link states must be unguessable"
    assert len({item["code_challenge"] for item in links}) == len(links)
    for item in links:
        assert CLIENT_SECRET not in item["raw"] and "code_verifier" not in item["raw"] and "client_secret" not in item["raw"]
    assert google_token.requests == []


def test_link_completes_with_pkce_and_stores_the_token_encrypted(hub, gmail, google_token, sandbox):
    gmail.email = MAILBOX

    async def go(c):
        item = await link(c, "work")
        return item, await callback(c, state=item["state"], code="auth-code-1")
    item, page = drive(hub, go)
    assert page.status_code == 200 and MAILBOX in page.text and "work" in page.text
    assert len(google_token.requests) == 1
    sent = google_token.requests[0]
    assert sent["code"] == "auth-code-1" and sent["grant_type"] == "authorization_code"
    assert sent["redirect_uri"] == f"{BASE}/accounts/callback"
    assert s256(sent["code_verifier"]) == item["code_challenge"], "the code was redeemed without its PKCE verifier"
    assert stored_email("work") == MAILBOX
    path = sandbox.hub / "tokens" / "work.token"
    raw = path.read_bytes()
    assert not raw.startswith(b"{") and not leaks(raw), "hosted token file is not encrypted"
    if POSIX:
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o077 == 0
    assert not leaks(page.text) and "auth-code-1" not in page.text and sent["code_verifier"] not in page.text
    assert page.headers["cache-control"] == "no-store" and page.headers["referrer-policy"] == "no-referrer"
    assert "set-cookie" not in page.headers
    assert not files_leaking(sandbox.tmp, CANARIES)


FORGED_STATES = ["", "forged", "work", "null", "undefined", "0", "*", "%", "../x", "A" * 43, "A" * 4096,
                 "state", "[object Object]", "true"]


@pytest.mark.parametrize("forged", FORGED_STATES)
def test_forged_state_links_nothing_and_does_not_burn_the_real_one(hub, gmail, google_token, sandbox, forged):
    async def go(c):
        item = await link(c, "work")
        real = item["state"]
        variants = [forged, real[:-1], real + "A", real.swapcase(), real[1:], "x" + real, real[::-1], real + "%00",
                    real + " ", " " + real, real.replace("-", "+").replace("_", "/") + "="]
        refused = [await callback(c, state=v, code="c") for v in variants if v != real]
        refused.append(await c.get("/accounts/callback?code=c"))
        refused.append(await c.get(f"/accounts/callback?code=c&state[]={real}"))
        refused.append(await c.get(f"/accounts/callback?code=c&State={real}"))
        refused.append(await c.get(f"/accounts/callback?code=c&state={quote(quote(real + '!'))}"))
        before = list(google_token.requests)
        return refused, before, await callback(c, state=real, code="good")
    refused, before, ok = drive(hub, go)
    assert all(r.status_code == 400 for r in refused)
    assert before == [], "a forged state made the hub talk to Google"
    assert ok.status_code == 200, "forged attempts invalidated the genuine link"
    assert store.aliases() == ["work"]


def test_link_state_is_single_use(hub, gmail, google_token):
    async def go(c):
        item = await link(c, "work")
        first = await callback(c, state=item["state"], code="c1")
        again = [await callback(c, state=item["state"], code=code) for code in ("c1", "c2")]
        return first, again
    first, again = drive(hub, go)
    assert first.status_code == 200
    assert [r.status_code for r in again] == [400, 400]
    assert len(google_token.requests) == 1, "a replayed link was redeemed at Google again"


def test_link_state_is_consumed_even_when_the_exchange_fails(hub, gmail, google_token):
    google_token.status, google_token.body = 400, {"error": "invalid_grant", "error_description": "Bad Request"}

    async def go(c):
        item = await link(c, "work")
        failed = await callback(c, state=item["state"], code="wrong")
        google_token.status, google_token.body = 200, TokenEndpoint().body
        return failed, await callback(c, state=item["state"], code="right")
    failed, retry = drive(hub, go)
    assert failed.status_code == 400 and retry.status_code == 400
    assert len(google_token.requests) == 1 and store.aliases() == []


def test_two_simultaneous_callbacks_for_one_state_link_once(hub, gmail, google_token):
    async def go(c):
        item = await link(c, "work")
        return await asyncio.gather(*[callback(c, state=item["state"], code=f"c{i}") for i in range(8)])
    codes = sorted(r.status_code for r in drive(hub, go))
    assert codes == [200] + [400] * 7 and len(google_token.requests) == 1


def test_denied_or_codeless_callback_links_nothing_and_ends_the_link(hub, gmail, google_token):
    async def go(c):
        item = await link(c, "work")
        denied = await callback(c, state=item["state"], error="access_denied")
        return denied, await callback(c, state=item["state"], code="late")
    denied, late = drive(hub, go)
    assert denied.status_code == 400 and late.status_code == 400
    assert google_token.requests == [] and store.aliases() == []


class Clock:
    def __init__(self):
        self.offset = 0.0

    def time(self):
        return time.time() + self.offset


def test_link_expires(hub, gmail, google_token, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(hosted, "time", clock)

    async def go(c):
        late = await link(c, "late")
        early = await link(c, "early")
        clock.offset = hosted.LINK_TTL - 5
        in_time = await callback(c, state=early["state"], code="c")
        clock.offset = hosted.LINK_TTL + 1
        expired = await callback(c, state=late["state"], code="c")
        clock.offset = 0  # winding the clock back must not revive it
        revived = await callback(c, state=late["state"], code="c")
        return in_time, expired, revived
    in_time, expired, revived = drive(hub, go)
    assert in_time.status_code == 200
    assert expired.status_code == 400 and revived.status_code == 400
    assert store.aliases() == ["early"] and len(google_token.requests) == 1
    assert hosted.LINK_TTL <= 900, "link lifetime should stay short"


def test_expired_links_are_forgotten(hub, gmail, google_token, monkeypatch):
    """Old states must be dropped, not kept for ever (they are bearer capabilities)."""
    clock = Clock()
    monkeypatch.setattr(hosted, "time", clock)

    async def go(c):
        old = [await link(c, f"old{i}") for i in range(5)]
        clock.offset = hosted.LINK_TTL + 1
        await link(c, "fresh")  # issuing a new link sweeps the expired ones
        clock.offset = 0
        return [await callback(c, state=item["state"], code="c") for item in old]
    assert [r.status_code for r in drive(hub, go)] == [400] * 5
    assert google_token.requests == []


def test_each_state_is_bound_to_its_own_alias(hub, gmail, google_token):
    async def go(c):
        gmail.email = "w@example.net"
        work = await link(c, "work")
        gmail.email = "p@example.net"
        personal, _third = await link(c, "personal"), await link(c, "third")
        a = await callback(c, state=personal["state"], code="c1", alias="work", account="work")
        gmail.email = "w@example.net"
        b = await callback(c, state=work["state"], code="c2", alias="third")
        return a, b
    a, b = drive(hub, go)
    assert a.status_code == b.status_code == 200
    assert stored_email("personal") == "p@example.net" and stored_email("work") == "w@example.net"
    assert store.aliases() == ["personal", "work"], "a query parameter redirected the link to another alias"
    assert "personal" in a.text and "work" in b.text


@pytest.mark.parametrize("alias", ["work", "WORK", "Work"])
def test_an_alias_cannot_be_repointed_at_another_mailbox(hub, gmail, google_token, sandbox, alias):
    """If the owner is tricked into opening a link while signed in to the wrong Google account (or a
    link leaks and an attacker completes it), an existing alias must keep pointing at the same mailbox.
    Otherwise 'send from work' would silently use a mailbox the attacker controls, or the owner's drafts
    would land in the attacker's account."""
    seed("work", MAILBOX)
    original = (sandbox.hub / "tokens" / "work.token").read_bytes()
    gmail.email = ATTACKER

    async def go(c):
        item = await link(c, alias)
        return await callback(c, state=item["state"], code="c")
    page = drive(hub, go)
    assert (sandbox.hub / "tokens" / "work.token").read_bytes() == original
    assert stored_email("work") == MAILBOX
    if alias == "work":
        assert page.status_code == 400 and MAILBOX not in page.text
        assert store.aliases() == ["work"]


def test_relinking_the_same_mailbox_is_allowed_case_insensitively(hub, gmail, google_token):
    seed("work", MAILBOX)
    gmail.email = MAILBOX.upper()

    async def go(c):
        item = await link(c, "work")
        return await callback(c, state=item["state"], code="c")
    assert drive(hub, go).status_code == 200


@pytest.mark.parametrize("alias", BAD_ALIASES, ids=repr)
def test_hosted_link_refuses_unsafe_aliases(hub, gmail, google_token, sandbox, alias):
    alias = at(alias, sandbox)
    before = tree(sandbox.tmp)

    async def go(c):
        return await rpc(c, "tools/call", {"name": "link_account", "arguments": link_args(alias)}, token="owner-token")
    r = drive(hub, go)
    assert not rpc_granted(r) and "accounts.google.com" not in r.text
    assert tree(sandbox.tmp) == before


@pytest.mark.parametrize("failure", ["invalid_grant", "garbage", "server_error", "no_refresh", "profile_error", "raise"])
def test_failed_link_page_reveals_nothing(hub, gmail, google_token, sandbox, capfd, logs, monkeypatch, failure):
    secret_detail = "INTERNAL-DETAIL-9c1f"
    if failure == "invalid_grant":
        google_token.status, google_token.body = 400, {"error": "invalid_grant", "error_description": secret_detail}
    elif failure == "garbage":
        google_token.body = f"<html>{secret_detail}</html>"
    elif failure == "server_error":
        google_token.status, google_token.body = 500, secret_detail
    elif failure == "no_refresh":
        google_token.body = {"access_token": ACCESS, "expires_in": 3600, "token_type": "Bearer", "scope": GMAIL_SCOPE}
    elif failure == "profile_error":
        gmail.fail = RuntimeError(f"profile lookup failed for token {ACCESS} {secret_detail}")
    elif failure == "raise":
        def boom(self, **kwargs):
            raise ValueError(f"could not redeem code={kwargs.get('code')} with secret {CLIENT_SECRET} {secret_detail}")
        monkeypatch.setattr(hosted.Flow, "fetch_token", boom)

    async def go(c):
        item = await link(c, "work")
        return item, await callback(c, state=item["state"], code="the-auth-code")
    item, page = drive(hub, go)
    captured = capfd.readouterr()
    verifier = google_token.requests[0]["code_verifier"] if google_token.requests else "no-verifier-sent"
    if failure == "no_refresh":
        # a token without a refresh token is useless for a long-lived hub; either outcome is fine
        # as long as nothing secret is shown
        assert page.status_code in (200, 400)
    else:
        assert page.status_code == 400 and store.aliases() == []
    for text in (page.text, captured.out + captured.err + logs.getvalue()):
        assert not leaks(text), f"secret shown after a failed link ({failure}): {leaks(text)}"
        assert secret_detail not in text and "the-auth-code" not in text and verifier not in text
        assert item["state"] not in text
    assert "Traceback" not in page.text


def test_callback_page_escapes_what_google_returns(hub, gmail, google_token):
    gmail.email = '"><script>alert(1)</script><img/src=x/onerror=alert(2)>@evil.example'

    async def go(c):
        item = await link(c, "work")
        return await callback(c, state=item["state"], code="c")
    page = drive(hub, go)
    assert "<script>" not in page.text and "<img" not in page.text
    assert "&lt;script&gt;" in page.text


def test_callback_reflects_no_request_data(hub, gmail, google_token):
    payload = "<script>alert(1)</script>"

    async def go(c):
        return (await callback(c, state=payload, code=payload, error=payload, error_description=payload),
                await c.get("/accounts/callback", params={"state": "x", "code": "y"}, headers={"Referer": payload,
                                                                                               "User-Agent": payload}))
    for page in drive(hub, go):
        assert page.status_code == 400 and payload not in page.text and "alert" not in page.text


def test_link_only_works_for_the_address_it_was_made_for(hub, gmail, google_token):
    async def go(c):
        gmail.email = MAILBOX
        item = await link(c, "work")
        gmail.email = ATTACKER  # someone else opens the link and signs in
        return await callback(c, state=item["state"], code="c")
    r = drive(hub, go)
    assert r.status_code == 400 and "different address" in r.text
    assert stored_email("work") is None


def test_stranger_cannot_mint_or_learn_link_states(hub, gmail, google_token):
    async def go(c):
        out = []
        for token in (None, "attacker-token", "unverified-token"):
            out.append(await rpc(c, "tools/call", {"name": "link_account", "arguments": link_args("mine")}, token=token))
        item = await link(c, "work")
        out.append(await rpc(c, "tools/call", {"name": "list_accounts", "arguments": {}}, token="attacker-token"))
        return item, out
    item, out = drive(hub, go)
    for r in out:
        assert not rpc_granted(r) and "accounts.google.com" not in r.text and item["state"] not in r.text


def test_owner_tool_output_never_contains_stored_tokens_after_linking(hub, gmail, google_token):
    gmail.email = MAILBOX

    async def go(c):
        item = await link(c, "work")
        await callback(c, state=item["state"], code="c")
        return [await rpc(c, "tools/call", {"name": n, "arguments": a}, token="owner-token") for n, a in {
            "list_accounts": {}, "search_mail": {"query": "x"}, "get_message": {"account": "work", "message_id": "m1"},
            "list_labels": {"account": "work"}}.items()]
    for r in drive(hub, go):
        assert rpc_granted(r) and not leaks(r.text)


# ========================================================================================= local

CLIENT_FILE = {"installed": {"client_id": GOOGLE_CLIENT_ID, "client_secret": CLIENT_SECRET,
                             "auth_uri": "https://accounts.google.com/o/oauth2/v2/auth",
                             "token_uri": "https://oauth2.googleapis.com/token", "redirect_uris": ["http://localhost"]}}


def get(url: str, **params):
    return httpx2.get(url, params=params, trust_env=False, timeout=5)


def port_open(redirect: str) -> bool:
    parts = urlparse(redirect)
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex((parts.hostname, parts.port)) == 0


def settle(alias: str, seconds: float = 8.0) -> str | None:
    """Wait until the flow for `alias` leaves the 'waiting' state; return its final status (None = linked)."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        if linking.status.get(alias) != "waiting for sign-in":
            return linking.status.get(alias)
        time.sleep(0.05)
    return linking.status.get(alias)


@pytest.fixture
def local(sandbox, gmail, google_token, monkeypatch):
    sandbox.hub.mkdir(parents=True, exist_ok=True)
    (sandbox.hub / "credentials.json").write_text(json.dumps(CLIENT_FILE))
    binds: list[tuple[str, int]] = []
    real_make = wsgiref.simple_server.make_server

    def spy(host, port, app, **kwargs):
        server = real_make(host, port, app, **kwargs)
        binds.append((host, server.server_port))
        return server
    monkeypatch.setattr(wsgiref.simple_server, "make_server", spy)
    started: list[dict] = []

    def start(alias: str, **kwargs) -> dict:
        url = linking.start(alias, **kwargs)
        item = {**q(url), "url": url, "alias": alias}
        started.append(item)
        return item
    sandbox.start, sandbox.binds = start, binds
    yield sandbox
    for item in started:  # end every listener before the sandbox is torn down
        try:
            get(item["redirect_uri"], state=item["state"], error="test-cleanup")
        except Exception:
            pass
    for item in started:
        settle(item["alias"], 3)
    time.sleep(0.1)


def test_local_link_url_and_listener_are_locked_to_loopback(local, google_token):
    item = local.start("work")
    redirect = urlparse(item["redirect_uri"])
    assert (redirect.scheme, redirect.hostname, redirect.path) == ("http", "127.0.0.1", "/")
    assert local.binds == [("127.0.0.1", redirect.port)], "the sign-in listener must bind to loopback only"
    assert urlparse(item["url"]).netloc == "accounts.google.com"
    assert item["code_challenge_method"] == "S256" and len(item["state"]) >= 22
    assert item["scope"].split() == [GMAIL_SCOPE]
    assert CLIENT_SECRET not in item["url"] and "code_verifier" not in item["url"]
    assert local.browser_opened == [item["url"]]
    assert linking.status == {"work": "waiting for sign-in"}


def test_local_states_are_unique(local):
    states = [local.start(f"a{i}", open_browser=False)["state"] for i in range(6)]
    assert len(set(states)) == 6


@pytest.mark.parametrize("forged", ["", "forged", "work", "null", "A" * 30, "A" * 5000, "../x", "%00"])
def test_local_forged_state_is_ignored_and_listener_survives(local, gmail, google_token, forged):
    gmail.email = MAILBOX
    item = local.start("work", open_browser=False)
    real = item["state"]
    for attempt in (forged, real[:-1], real + "x", real.swapcase(), real[1:]):
        if attempt == real:
            continue
        r = get(item["redirect_uri"], state=attempt, code="stolen")
        assert r.status_code == 200 and "Signed in" not in r.text
    assert "Signed in" not in get(item["redirect_uri"], code="stolen").text
    assert "Signed in" not in get(item["redirect_uri"] + "?code=stolen&State=" + real).text
    assert linking.status["work"] == "waiting for sign-in"
    assert google_token.requests == [] and store.aliases() == []
    assert "Signed in" in get(item["redirect_uri"], state=real, code="genuine").text
    assert settle("work") is None and stored_email("work") == MAILBOX
    sent = google_token.requests[0]
    assert sent["code"] == "genuine" and s256(sent["code_verifier"]) == item["code_challenge"]
    assert sent["redirect_uri"] == item["redirect_uri"]
    if POSIX:
        assert (local.hub / "tokens" / "work.token").stat().st_mode & 0o777 == 0o600


def test_local_link_cannot_be_replayed(local, gmail, google_token):
    item = local.start("work", open_browser=False)
    get(item["redirect_uri"], state=item["state"], code="c1")
    assert settle("work") is None
    for _ in range(40):
        if not port_open(item["redirect_uri"]):
            break
        time.sleep(0.05)
    assert not port_open(item["redirect_uri"]), "the listener stayed up after the link completed"
    with pytest.raises(httpx2.HTTPError):
        get(item["redirect_uri"], state=item["state"], code="c2")
    assert len(google_token.requests) == 1


def test_local_denied_sign_in_links_nothing_and_closes(local, gmail, google_token):
    item = local.start("work", open_browser=False)
    get(item["redirect_uri"], state=item["state"], error="access_denied")
    assert "cancelled" in (settle("work") or "")
    assert google_token.requests == [] and store.aliases() == []
    time.sleep(0.2)
    assert not port_open(item["redirect_uri"])


def test_local_link_times_out_and_stops_listening(local, gmail, google_token, monkeypatch):
    monkeypatch.setattr(linking, "WAIT", 1)
    item = local.start("work", open_browser=False)
    assert "timed out" in (settle("work", 6) or "")
    time.sleep(0.2)
    assert not port_open(item["redirect_uri"]), "an expired link is still listening"
    with pytest.raises(httpx2.HTTPError):
        get(item["redirect_uri"], state=item["state"], code="late")
    assert google_token.requests == [] and store.aliases() == []
    assert linking.WAIT == 1 and 0 < 600 <= 900


def test_local_default_wait_is_bounded():
    assert 0 < linking.WAIT <= 900


def test_local_flows_do_not_mix_aliases(local, gmail, google_token):
    a, b = local.start("alpha", open_browser=False), local.start("beta", open_browser=False)
    assert a["redirect_uri"] != b["redirect_uri"] and a["state"] != b["state"]
    assert "Signed in" not in get(b["redirect_uri"], state=a["state"], code="x").text
    assert "Signed in" not in get(a["redirect_uri"], state=b["state"], code="x").text
    assert google_token.requests == []
    gmail.email = "alpha-box@example.net"
    assert "Signed in" in get(a["redirect_uri"], state=a["state"], code="for-alpha", alias="beta").text
    assert settle("alpha") is None
    assert store.aliases() == ["alpha"] and stored_email("alpha") == "alpha-box@example.net"
    assert linking.status == {"beta": "waiting for sign-in"}
    assert google_token.requests[0]["redirect_uri"] == a["redirect_uri"]
    assert s256(google_token.requests[0]["code_verifier"]) == a["code_challenge"]


def test_local_alias_cannot_be_repointed_at_another_mailbox(local, gmail, google_token):
    token_file = seed("work", MAILBOX)
    original = token_file.read_bytes()
    gmail.email = ATTACKER
    item = local.start("work", open_browser=False)
    get(item["redirect_uri"], state=item["state"], code="c")
    status = settle("work")
    assert status and "already belongs" in status and MAILBOX not in status
    assert token_file.read_bytes() == original and stored_email("work") == MAILBOX


def test_local_listener_reflects_nothing(local):
    item = local.start("work", open_browser=False)
    payload = "<script>alert(1)</script>"
    for r in (get(item["redirect_uri"], state=payload, code=payload, error=payload),
              httpx2.get(item["redirect_uri"] + quote(payload), trust_env=False, headers={"User-Agent": payload})):
        assert payload not in r.text and "alert" not in r.text
        assert r.headers["content-type"].startswith("text/plain")
        assert item["state"] not in r.text


@pytest.mark.parametrize("alias", BAD_ALIASES, ids=repr)
def test_local_link_refuses_unsafe_aliases_before_doing_anything(local, alias):
    alias = at(alias, local)
    before = tree(local.tmp)
    with pytest.raises(ValueError):
        linking.start(alias)
    is_error, text = local_call("link_account", {"alias": alias})
    assert is_error and "accounts.google.com" not in text
    assert local.binds == [] and local.browser_opened == [] and linking.status == {}
    assert tree(local.tmp) == before


@pytest.mark.parametrize("failure", ["invalid_grant", "garbage", "profile_error"])
def test_local_failure_status_shown_in_chat_reveals_nothing(local, gmail, google_token, capfd, failure):
    """linking.status is echoed by list_accounts, i.e. into the model's context."""
    if failure == "invalid_grant":
        google_token.status, google_token.body = 400, {"error": "invalid_grant", "error_description": "Bad Request"}
    elif failure == "garbage":
        google_token.body = "<html>not json</html>"
    else:
        gmail.fail = RuntimeError("profile lookup failed")
    item = local.start("work", open_browser=False)
    get(item["redirect_uri"], state=item["state"], code="the-auth-code")
    status = settle("work") or ""
    assert status.startswith("linking failed") and store.aliases() == []
    is_error, listing = local_call("list_accounts", {})
    captured = capfd.readouterr()
    verifier = google_token.requests[0]["code_verifier"]
    for text in (status, listing, captured.out):
        assert not leaks(text) and "the-auth-code" not in text and verifier not in text and item["state"] not in text
    assert captured.out == "", "local mode wrote to stdout, which carries the MCP protocol"


def test_local_link_needs_a_client_file_and_says_only_where(sandbox, gmail):
    with pytest.raises(ValueError) as error:
        linking.start("work")
    assert str(sandbox.hub) in str(error.value) and not leaks(str(error.value))
    assert sandbox.browser_opened == [] and linking.status == {}


def test_local_link_tool_reports_url_without_secrets(local, gmail):
    is_error, text = local_call("link_account", {"alias": "work"})
    assert not is_error and "accounts.google.com" in text
    assert CLIENT_SECRET not in text and "code_verifier" not in text
    local.start  # the flow started by the tool is cleaned up by its own timeout thread; cancel it now
    url = next(u for u in local.browser_opened)
    get(q(url)["redirect_uri"], state=q(url)["state"], error="test-cleanup")
    settle("work", 3)
