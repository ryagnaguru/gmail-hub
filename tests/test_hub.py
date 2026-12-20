import asyncio
import base64
import json
import sys
import time
from urllib.parse import parse_qs, urlparse

import httpx2
import pytest
from cryptography.fernet import Fernet
from fastmcp import Client
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from google.oauth2.credentials import Credentials

from gmail_hub import hosted, linking, mail, store, wizard
from gmail_hub.server import build_server


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("GMAIL_HUB_DIR", str(tmp_path))
    monkeypatch.delenv("GMAIL_HUB_KEY", raising=False)
    monkeypatch.delenv("GMAIL_HUB_ALLOW_SEND", raising=False)
    return tmp_path


def names(server):
    async def go():
        async with Client(server) as c:
            return {t.name for t in await c.list_tools()}
    return asyncio.run(go())


def test_send_is_opt_in(monkeypatch):
    assert "send_message" not in names(build_server())
    monkeypatch.setenv("GMAIL_HUB_ALLOW_SEND", "1")
    assert "send_message" in names(build_server())


def test_local_has_attachments_hosted_does_not():
    assert "download_attachment" in names(build_server())
    assert "download_attachment" not in names(build_server(hosted=True))


@pytest.mark.parametrize("bad", ["../x", "a/b", "", "all", "a" * 33])
def test_bad_alias(bad):
    with pytest.raises(ValueError):
        store.check_alias(bad)


def test_tokens_encrypted_and_private(isolated, monkeypatch):
    monkeypatch.setenv("GMAIL_HUB_KEY", Fernet.generate_key().decode())
    store.save("work", "me@example.com", Credentials(token="t", refresh_token="secret-refresh"))
    path = isolated / "tokens" / "work.token"
    assert b"secret-refresh" not in path.read_bytes()
    if sys.platform != "win32":
        assert path.stat().st_mode & 0o777 == 0o600
    assert store.load("work")["email"] == "me@example.com"
    monkeypatch.setenv("GMAIL_HUB_KEY", Fernet.generate_key().decode())
    with pytest.raises(ValueError):
        store.load("work")


def test_reply_all_recipients():
    h = {"from": '"Doe, Jane" <jane@x.com>', "to": "Me <me@x.com>, bob@x.com", "cc": "jane@x.com, amy@x.com"}
    to, cc = mail.reply_recipients(h, "me@x.com", True)
    assert to == h["from"]
    assert cc == "bob@x.com, amy@x.com"


def test_html_body():
    data = base64.urlsafe_b64encode(b"<style>x{}</style><p>Hi &amp; bye</p>").decode()
    assert mail.extract({"payload": {"mimeType": "text/html", "body": {"data": data}}})[0] == "Hi & bye"


def hosted_app():
    tokens = {
        "good": {"client_id": "a", "scopes": [], "email": "me@example.com", "email_verified": "true"},
        "other": {"client_id": "b", "scopes": [], "email": "evil@example.com", "email_verified": "true"},
        "unverified": {"client_id": "c", "scopes": [], "email": "me@example.com", "email_verified": "false"},
    }
    return hosted.build_hosted(base_url="https://hub.test", owner="Me@example.com", client_id="id",
                               client_secret="sec", auth=StaticTokenVerifier(tokens=tokens)).http_app(
        stateless_http=True, json_response=True, allowed_hosts=["hub.test"])


def rpc(app, method, params=None, token=None):
    async def go():
        headers = {"Accept": "application/json, text/event-stream"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        async with app.router.lifespan_context(app):
            async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="https://hub.test") as c:
                return await c.post("/mcp", headers=headers,
                                    json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    return asyncio.run(go())


def test_hosted_requires_token():
    assert rpc(hosted_app(), "tools/list").status_code == 401


def test_hosted_owner_only():
    ok = rpc(hosted_app(), "tools/list", token="good").json()
    assert "link_account" in json.dumps(ok)
    for token in ("other", "unverified"):
        assert rpc(hosted_app(), "tools/list", token=token).status_code == 401


def test_link_callback_rejects_unknown_state():
    app = hosted_app()

    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="https://hub.test") as c:
            return await c.get("/accounts/callback?state=forged&code=x")
    assert asyncio.run(go()).status_code == 400


def test_link_flow_is_single_use(monkeypatch):
    app = hosted_app()
    monkeypatch.setattr(hosted.Flow, "fetch_token", lambda self, **kw: None)
    monkeypatch.setattr(hosted.Flow, "credentials", property(lambda self: None))
    added = []
    monkeypatch.setattr(store, "add", lambda alias, creds, expect="": added.append(alias) or "w@example.com")

    result = rpc(app, "tools/call", {"name": "link_account", "arguments": {"alias": "work", "email": "w@example.com"}}, token="good").json()
    url = result["result"]["structuredContent"]["url"]
    query = parse_qs(urlparse(url).query)
    assert query["redirect_uri"] == ["https://hub.test/accounts/callback"]
    assert query["code_challenge_method"] == ["S256"]

    async def go():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="https://hub.test") as c:
            path = f"/accounts/callback?state={query['state'][0]}&code=x"
            return (await c.get(path)).status_code, (await c.get(path)).status_code
    assert asyncio.run(go()) == (200, 400)
    assert added == ["work"]


CLIENT = {"installed": {"client_id": "id.apps.googleusercontent.com", "client_secret": "s",
                        "auth_uri": "https://accounts.google.com/o/oauth2/v2/auth",
                        "token_uri": "https://oauth2.googleapis.com/token", "redirect_uris": ["http://localhost"]}}


def test_wizard_finds_only_desktop_clients(tmp_path):
    (tmp_path / "client_secret_web.json").write_text(json.dumps({"web": {}}))
    assert wizard.newest_download(0, tmp_path) is None
    good = tmp_path / "client_secret_desktop.json"
    good.write_text(json.dumps(CLIENT))
    assert wizard.newest_download(0, tmp_path) == good
    wizard.install_client(good)
    assert wizard.client_kind(store.client_file()) == "installed"
    with pytest.raises(ValueError):
        wizard.install_client(tmp_path / "client_secret_web.json")


def test_register_desktop_keeps_other_servers_and_refuses_bad_json(tmp_path):
    path = tmp_path / "claude_desktop_config.json"
    path.write_text(json.dumps({"preferences": {"a": 1}, "mcpServers": {"other": {"command": "x"}}}))
    wizard.register_desktop(path, ["/bin/gmail-hub"])
    config = json.loads(path.read_text())
    assert config["preferences"] == {"a": 1} and set(config["mcpServers"]) == {"other", "gmail-hub"}
    path.write_text("{broken")
    with pytest.raises(ValueError):
        wizard.register_desktop(path, ["/bin/gmail-hub"])
    assert path.read_text() == "{broken"


def test_link_from_chat(isolated, monkeypatch):
    (isolated / "credentials.json").write_text(json.dumps(CLIENT))
    monkeypatch.setattr(linking.InstalledAppFlow, "fetch_token", lambda self, **kw: None)
    monkeypatch.setattr(linking.InstalledAppFlow, "credentials", property(lambda self: None))
    added = []
    monkeypatch.setattr(store, "add", lambda alias, creds: added.append(alias))
    query = parse_qs(urlparse(linking.start("work", open_browser=False)).query)
    redirect = query["redirect_uri"][0]
    assert redirect.startswith("http://127.0.0.1:") and query["code_challenge_method"] == ["S256"]
    httpx2.get(f"{redirect}?state=forged&code=x", trust_env=False)
    assert linking.status["work"] == "waiting for sign-in"
    httpx2.get(f"{redirect}?state={query['state'][0]}&code=x", trust_env=False)
    for _ in range(50):
        if "work" not in linking.status:
            break
        time.sleep(0.1)
    assert added == ["work"] and "work" not in linking.status


def test_serve_takes_exactly_one_owner(monkeypatch):
    for name, value in {"GMAIL_HUB_BASE_URL": "https://hub.test", "GOOGLE_CLIENT_ID": "id",
                        "GOOGLE_CLIENT_SECRET": "s", "GMAIL_HUB_KEY": Fernet.generate_key().decode(),
                        "GMAIL_HUB_OWNER_EMAIL": "me@example.com,friend@example.com"}.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit, match="exactly one"):
        hosted.serve()


@pytest.mark.parametrize("headers", [
    {"From": "Boss <boss@corp.com> <x@y", "Reply-To": "attacker@evil.com <z@w"},
    {"From": "boss@corp.com", "Reply-To": "attacker@evil.com"},
    {"From": "Boss <boss@corp.com> <x@y"},
])
def test_reply_will_not_send_to_an_unclear_address(monkeypatch, headers):
    monkeypatch.setenv("GMAIL_HUB_ALLOW_SEND", "1")
    store.save("work", "me@example.com", Credentials(token="t"))
    sent = []

    class Fake:
        def __getattr__(self, name):
            return lambda **kw: self

        def send(self, **kw):
            sent.append(kw)
            return self

        def execute(self):
            return {"threadId": "t1", "payload": {"headers": [{"name": k, "value": v} for k, v in headers.items()]}}

    monkeypatch.setattr(store, "service", lambda alias: Fake())

    async def go():
        async with Client(build_server()) as c:
            await c.call_tool("reply", {"account": "work", "message_id": "m", "body": "b", "send": True})
    with pytest.raises(Exception, match="unclear or differs"):
        asyncio.run(go())
    assert not sent


def test_pairing_files_are_private(isolated, monkeypatch):
    monkeypatch.setenv("GMAIL_HUB_DIR", str(isolated / "fresh"))
    hosted.open_pairing()
    assert hosted.pairing_open()
    if sys.platform != "win32":
        assert (isolated / "fresh").stat().st_mode & 0o777 == 0o700
        assert (isolated / "fresh" / "pair-until").stat().st_mode & 0o777 == 0o600
