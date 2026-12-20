"""Hosted mode: nobody but the verified owner address gets past the door.

These tests talk HTTP to the app that hosted.build_hosted() produces. Tokens come from a fixed
table (owner / attacker / owner-but-unverified) so each case is exact; the real Google sign-in
path is covered in test_security_oauth.py.
"""
from __future__ import annotations

import json

import pytest
from cryptography.fernet import Fernet

from test_security_util import (ATTACKER, CANARIES, HOSTED_TOOL_CALLS, MCP_HEADERS, MCP_METHODS, OWNER,
                                STATIC_TOKENS, drive, files_leaking, gmail, leaks, parse_rpc, rpc, rpc_granted,
                                sandbox, seed, static_hosted, tree)

MAILBOX = "private-mailbox-7731@example.net"  # the linked account; must never be shown to a stranger
INTRUDERS = ["attacker-token", "unverified-token"]


@pytest.fixture
def linked(sandbox, gmail, monkeypatch):
    """A hosted hub with one linked, encrypted mailbox."""
    monkeypatch.setenv("GMAIL_HUB_KEY", Fernet.generate_key().decode())
    seed("work", MAILBOX)
    return sandbox


def assert_nothing_disclosed(text: str):
    assert MAILBOX not in text
    assert OWNER not in text.lower()
    assert not leaks(text)
    for marker in ("search_mail", "get_message", "accounts.google.com", '"work"', "'work'"):
        assert marker not in text


# ------------------------------------------------------------------------------------ no token

@pytest.mark.parametrize("method", MCP_METHODS)
def test_no_token_every_mcp_method_is_401(linked, gmail, method):
    r = drive(static_hosted(), lambda c: rpc(c, method, MCP_METHODS[method]))
    assert r.status_code == 401
    assert "bearer" in r.headers.get("www-authenticate", "").lower()
    assert not rpc_granted(r)
    assert_nothing_disclosed(r.text)
    assert gmail.calls == [] and gmail.built == 0


@pytest.mark.parametrize("name", HOSTED_TOOL_CALLS)
def test_no_token_every_tool_is_401(linked, gmail, name):
    before = tree(linked.hub)
    r = drive(static_hosted(), lambda c: rpc(c, "tools/call", {"name": name, "arguments": HOSTED_TOOL_CALLS[name]}))
    assert r.status_code == 401
    assert gmail.calls == [] and tree(linked.hub) == before


@pytest.mark.parametrize("verb", ["GET", "DELETE", "PUT", "PATCH", "HEAD", "OPTIONS"])
def test_no_token_other_verbs_on_mcp_give_nothing(linked, verb):
    r = drive(static_hosted(), lambda c: c.request(verb, "/mcp", headers=MCP_HEADERS))
    assert r.status_code in (401, 403, 404, 405)
    assert_nothing_disclosed(r.text)


BAD_AUTHORIZATION = [
    "", "Bearer", "Bearer ", "Bearer null", "Bearer undefined", "Bearer None", "Bearer true", "Bearer *",
    "owner-token", "Token owner-token", "Basic b3duZXItdG9rZW46", "Basic b3duZXJAZXhhbXBsZS5jb206",
    "Bearer OWNER-TOKEN", "Bearer owner-toke", "Bearer owner-tokenX", "Bearer owner-token extra",
    "Bearer  owner-token ", "Bearer owner-token,attacker-token", "Bearer attacker-token owner-token",
    "Bearer owner%2Dtoken", "Bearer ../owner-token", "Bearer owner-token\t", f"Bearer {OWNER}",
    "Bearer eyJhbGciOiJub25lIn0.eyJlbWFpbCI6Im93bmVyQGV4YW1wbGUuY29tIiwiZW1haWxfdmVyaWZpZWQiOnRydWV9.",
    "Negotiate owner-token", "Digest username=owner-token",
]


@pytest.mark.parametrize("value", BAD_AUTHORIZATION)
def test_malformed_or_near_miss_authorization_is_refused(linked, gmail, value):
    async def go(c):
        return (await rpc(c, "tools/list", headers={"Authorization": value}),
                await rpc(c, "tools/call", {"name": "list_accounts", "arguments": {}}, headers={"Authorization": value}))
    for r in drive(static_hosted(), go):
        assert not rpc_granted(r), f"Authorization: {value!r} was accepted"
        assert_nothing_disclosed(r.text)
    assert gmail.calls == []


SMUGGLED = [
    ({}, "?access_token=owner-token"),
    ({}, "?token=owner-token&authorization=Bearer%20owner-token"),
    ({"Cookie": "access_token=owner-token; Authorization=Bearer owner-token; session=owner-token"}, ""),
    ({"X-Authorization": "Bearer owner-token"}, ""),
    ({"Proxy-Authorization": "Bearer owner-token"}, ""),
    ({"X-Api-Key": "owner-token"}, ""),
    ({"X-Forwarded-Access-Token": "owner-token"}, ""),
]


@pytest.mark.parametrize("headers,suffix", SMUGGLED)
def test_token_is_only_accepted_in_the_authorization_header(linked, headers, suffix):
    r = drive(static_hosted(), lambda c: rpc(c, "tools/list", headers=headers, path="/mcp" + suffix))
    assert r.status_code == 401 and not rpc_granted(r)


def test_body_cannot_carry_the_token_or_identity(linked):
    async def go(c):
        return await c.post("/mcp", headers=MCP_HEADERS, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/list", "access_token": "owner-token",
            "params": {"_meta": {"authorization": "Bearer owner-token", "email": OWNER, "email_verified": True}}})
    r = drive(static_hosted(), go)
    assert r.status_code == 401 and not rpc_granted(r)


# ------------------------------------------------------------------------- signed in, not the owner

@pytest.mark.parametrize("token", INTRUDERS)
@pytest.mark.parametrize("method", MCP_METHODS)
def test_non_owner_every_mcp_method_is_refused(linked, gmail, method, token):
    r = drive(static_hosted(), lambda c: rpc(c, method, MCP_METHODS[method], token=token))
    assert not rpc_granted(r), f"{method} was served to {token}: {r.text[:300]}"
    assert_nothing_disclosed(r.text)
    assert gmail.calls == [] and gmail.built == 0


@pytest.mark.parametrize("token", INTRUDERS)
@pytest.mark.parametrize("name", HOSTED_TOOL_CALLS)
def test_non_owner_every_tool_is_refused(linked, gmail, name, token):
    before = tree(linked.hub)
    r = drive(static_hosted(),
              lambda c: rpc(c, "tools/call", {"name": name, "arguments": HOSTED_TOOL_CALLS[name]}, token=token))
    assert not rpc_granted(r), f"{name} ran for {token}: {r.text[:300]}"
    assert_nothing_disclosed(r.text)
    assert gmail.calls == [] and gmail.built == 0
    assert tree(linked.hub) == before, "a stranger changed the token store"


@pytest.mark.parametrize("token", INTRUDERS)
def test_non_owner_notifications_do_nothing(linked, gmail, token):
    async def go(c):
        out = []
        for method in ("notifications/initialized", "notifications/cancelled", "notifications/roots/list_changed",
                       "notifications/progress", "notifications/message"):
            out.append(await rpc(c, method, {"requestId": 1, "progressToken": 1, "progress": 1}, token=token,
                                 notification=True))
        return out
    for r in drive(static_hosted(), go):
        assert not rpc_granted(r)
        assert_nothing_disclosed(r.text)
    assert gmail.calls == []


@pytest.mark.parametrize("token", [None, *INTRUDERS])
def test_batched_requests_are_not_a_side_door(linked, gmail, token):
    async def go(c):
        headers = dict(MCP_HEADERS)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        batch = [{"jsonrpc": "2.0", "id": i, "method": m, "params": p}
                 for i, (m, p) in enumerate([("ping", {}), ("tools/list", {}),
                                             ("tools/call", {"name": "list_accounts", "arguments": {}})])]
        return await c.post("/mcp", headers=headers, json=batch)
    r = drive(static_hosted(), go)
    assert_nothing_disclosed(r.text)
    assert '"result"' not in r.text or '"isError":true' in r.text.replace(" ", "")
    assert gmail.calls == []


SPOOFED_IDENTITY_HEADERS = {
    "X-Forwarded-User": OWNER, "X-Forwarded-Email": OWNER, "X-Auth-Request-Email": OWNER, "X-Email": OWNER,
    "X-Goog-Authenticated-User-Email": f"accounts.google.com:{OWNER}", "X-User": OWNER, "Remote-User": OWNER,
    "X-Remote-User": OWNER, "Cf-Access-Authenticated-User-Email": OWNER, "From": OWNER,
    "X-Original-User": OWNER, "X-Email-Verified": "true",
}


@pytest.mark.parametrize("token", [None, "attacker-token"])
def test_identity_headers_are_ignored(linked, gmail, token):
    async def go(c):
        return (await rpc(c, "tools/list", token=token, headers=SPOOFED_IDENTITY_HEADERS),
                await rpc(c, "tools/call", {"name": "search_mail", "arguments": {"query": "x"}}, token=token,
                          headers=SPOOFED_IDENTITY_HEADERS))
    for r in drive(static_hosted(), go):
        assert not rpc_granted(r)
    assert gmail.calls == []


@pytest.mark.parametrize("token", [None, *INTRUDERS])
@pytest.mark.parametrize("path", ["/mcp/", "//mcp", "/MCP", "/Mcp", "/mcp/x", "/mcp/../mcp", "/./mcp", "/mcp%2F",
                                  "/mcp;x=1", "/%6dcp", "/sse", "/messages", "/messages/", "/", "/api/mcp",
                                  "/mcp?x=/health", "/health/../mcp", "/accounts/callback/../../mcp"])
def test_path_tricks_do_not_reach_the_tools(linked, gmail, path, token):
    async def go(c):
        out = [await rpc(c, "tools/list", token=token, path=path),
               await rpc(c, "tools/call", {"name": "list_accounts", "arguments": {}}, token=token, path=path)]
        if out[0].is_redirect:  # follow a trailing-slash style redirect by hand, same credentials
            out.append(await rpc(c, "tools/list", token=token, path=out[0].headers["location"]))
        return out
    for r in drive(static_hosted(), go):
        assert not rpc_granted(r), f"{path} served {token}"
        assert_nothing_disclosed(r.text)
    assert gmail.calls == []


def test_owner_is_served_so_the_refusals_above_mean_something(linked, gmail):
    async def go(c):
        return (await rpc(c, "tools/list", token="owner-token"),
                await rpc(c, "tools/call", {"name": "list_accounts", "arguments": {}}, token="owner-token"),
                await rpc(c, "tools/call", {"name": "search_mail", "arguments": {"query": "x"}}, token="owner-token"))
    listing, accounts, search = drive(static_hosted(), go)
    assert rpc_granted(listing) and "search_mail" in listing.text
    assert rpc_granted(accounts) and MAILBOX in accounts.text
    assert rpc_granted(search) and gmail.calls, search.text


def test_refusal_text_tells_a_stranger_nothing(linked):
    async def go(c):
        return [await rpc(c, "tools/call", {"name": n, "arguments": a}, token="attacker-token")
                for n, a in HOSTED_TOOL_CALLS.items()]
    for r in drive(static_hosted(), go):
        assert_nothing_disclosed(r.text)
        assert "Traceback" not in r.text and "site-packages" not in r.text and str(linked.tmp) not in r.text


# ------------------------------------------------------------------- what counts as "the owner"

def claims_served(claims: dict, owner: str = OWNER) -> bool:
    token = {"client_id": "c", "scopes": [], **claims}
    app = static_hosted(owner=owner, tokens={"t": token})
    return rpc_granted(drive(app, lambda c: rpc(c, "tools/list", token="t")))


@pytest.mark.parametrize("verified", ["true", "True", "TRUE", True])
def test_verified_owner_is_accepted(sandbox, verified):
    assert claims_served({"email": OWNER, "email_verified": verified})
    assert claims_served({"email": OWNER.upper(), "email_verified": verified})


NOT_VERIFIED = ["false", "False", False, None, "", "0", 0, "no", "null", "none", " true", "true ", "true\n", "truex",
                "yes", "1", 1, ["true"], {"value": "true"}, "true,false", "TRUE!"]


@pytest.mark.parametrize("verified", NOT_VERIFIED, ids=repr)
def test_owner_address_without_proper_verification_is_refused(sandbox, verified):
    assert not claims_served({"email": OWNER, "email_verified": verified})


def test_missing_verification_claim_is_refused(sandbox):
    assert not claims_served({"email": OWNER})
    assert not claims_served({"email": OWNER, "verified_email": True, "verified": True})


LOOKALIKES = [
    ATTACKER, "", None, "owner@example.com.evil.example", "owner@example.co", "owner@example.comm",
    "xowner@example.com", "owner@xexample.com", "owner@sub.example.com", "owner+x@example.com",
    "o.wner@example.com", "owner@example.com ", " owner@example.com", "owner@example.com\n", "owner@example.com\x00",
    "owner@example.com,attacker@evil.example", "attacker@evil.example,owner@example.com",
    "attacker@evil.example owner@example.com", "owner@example.com;attacker@evil.example",
    '"owner@example.com"@evil.example', "owner@example.com@evil.example", "owner%40example.com",
    "<owner@example.com>", "Owner <owner@example.com>", "mailto:owner@example.com", "owner＠example.com",
    "οwner@example.com", "owner@exаmple.com", "ｏｗｎｅｒ@example.com", "owner@example。com",
    ["owner@example.com"], {"email": "owner@example.com"}, True, 1, "*", "%", ".*", "owner@*",
]


@pytest.mark.parametrize("email", LOOKALIKES, ids=repr)
def test_lookalike_addresses_are_refused(sandbox, email):
    assert not claims_served({"email": email, "email_verified": "true"})


def test_owner_named_in_other_claims_is_not_enough(sandbox):
    assert not claims_served({"email": ATTACKER, "email_verified": "true", "sub": OWNER, "name": OWNER,
                              "preferred_username": OWNER, "upn": OWNER, "hd": "example.com",
                              "emails": [OWNER], "owner": OWNER, "aud": OWNER, "login": OWNER})
    assert not claims_served({"sub": OWNER, "email_verified": "true"})


def test_unicode_case_folding_cannot_turn_another_address_into_the_owner(sandbox):
    """U+212A (KELVIN SIGN) lower-cases to a plain 'k'. A different address must never compare equal
    to the owner's after normalisation."""
    kelvin = "\u212aate@example.com"
    assert kelvin != "kate@example.com"
    assert not claims_served({"email": kelvin, "email_verified": "true"}, owner="kate@example.com")


@pytest.mark.parametrize("owner", ["*", "%", ".*", "@example.com", "example.com", "@", "*@evil.example",
                                   "attacker@evil.example,owner@example.com", "none", "null", "true", "''", '""'])
def test_wildcard_or_malformed_owner_setting_fails_closed(sandbox, owner):
    """build_hosted is never handed these by serve(), but if it were, they must match nobody else."""
    tokens = dict(STATIC_TOKENS)
    tokens["blank"] = {"client_id": "c", "scopes": [], "email_verified": "true"}
    tokens["none-mail"] = {"client_id": "c", "scopes": [], "email": None, "email_verified": "true"}

    async def go(c):
        return [await rpc(c, "tools/list", token=t) for t in ("attacker-token", "unverified-token", "blank", "none-mail")]
    for r in drive(static_hosted(owner=owner, tokens=tokens), go):
        assert not rpc_granted(r), f"owner setting {owner!r} let someone in"


def test_owner_setting_is_trimmed_and_case_insensitive(sandbox):
    app = static_hosted(owner="  Owner@Example.COM \n")
    assert rpc_granted(drive(app, lambda c: rpc(c, "tools/list", token="owner-token")))
    assert not rpc_granted(drive(app, lambda c: rpc(c, "tools/list", token="attacker-token")))


# ---------------------------------------------------------------------------------- custom routes

SENSITIVE_PATHS = ["/.env", "/.git/config", "/tokens", "/tokens/", "/tokens/work.token", "/credentials.json",
                   "/accounts", "/accounts/", "/accounts/list", "/accounts/work", "/accounts/callback/work",
                   "/data/tokens/work.token", "/hub/tokens/work.token", "/static/../.env", "/..%2f.env",
                   "/%2e%2e/%2e%2e/gmail-hub-test-nonexistent", "/openapi.json", "/docs", "/redoc", "/metrics", "/debug", "/admin",
                   "/status", "/config", "/env", "/health/tokens", "/healthz", "/health/"]


@pytest.mark.parametrize("path", SENSITIVE_PATHS)
def test_no_route_serves_files_or_diagnostics(linked, path):
    r = drive(static_hosted(), lambda c: c.get(path))
    assert r.status_code in (301, 307, 308, 400, 401, 403, 404, 405), f"{path} -> {r.status_code}: {r.text[:200]}"
    assert_nothing_disclosed(r.text)


def test_health_says_ok_and_nothing_else(linked):
    r = drive(static_hosted(), lambda c: c.get("/health"))
    assert (r.status_code, r.text) == (200, "ok")
    assert not {"server", "x-powered-by"} & {k.lower() for k in r.headers}


@pytest.mark.parametrize("verb", ["POST", "PUT", "DELETE", "PATCH"])
def test_callback_and_health_reject_writes(linked, verb):
    before = tree(linked.hub)
    for path in ("/accounts/callback?state=x&code=y", "/health"):
        r = drive(static_hosted(), lambda c: c.request(verb, path))
        assert r.status_code == 405
    assert tree(linked.hub) == before


def test_cross_origin_page_gets_no_cors_grant_on_mcp(linked):
    async def go(c):
        headers = {"Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
                   "Access-Control-Request-Headers": "authorization,content-type"}
        return (await c.options("/mcp", headers=headers),
                await rpc(c, "tools/list", token="owner-token", headers={"Origin": "https://evil.example"}))
    for r in drive(static_hosted(), go):
        allow = r.headers.get("access-control-allow-origin", "")
        assert allow not in ("*", "https://evil.example"), "a hostile web page may read /mcp responses"


def test_unauthenticated_requests_never_touch_the_token_store(linked, gmail):
    before = tree(linked.hub)

    async def go(c):
        for method, params in MCP_METHODS.items():
            await rpc(c, method, params)
            await rpc(c, method, params, token="attacker-token")
        for path in SENSITIVE_PATHS:
            await c.get(path)
        await c.get("/accounts/callback?state=a&code=b")
    drive(static_hosted(), go)
    assert tree(linked.hub) == before and gmail.calls == []
    assert not files_leaking(linked.tmp, CANARIES)
    assert json.dumps(sorted(before)) == json.dumps(["tokens/work.token"])
