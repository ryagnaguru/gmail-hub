"""Link an account from inside a chat in local mode: loopback OAuth that never blocks the MCP server."""
from __future__ import annotations

import threading
import time
import webbrowser
import wsgiref.simple_server
from urllib.parse import parse_qs

from google_auth_oauthlib.flow import InstalledAppFlow

from . import store

WAIT = 600
status: dict[str, str] = {}  # alias -> progress or failure, until it succeeds


class _Quiet(wsgiref.simple_server.WSGIRequestHandler):
    def log_message(self, *args):  # stdout carries the MCP protocol
        pass


def start(alias: str, open_browser: bool = True) -> str:
    """Return the sign-in URL; a background thread waits for Google to redirect back."""
    store.check_alias(alias)
    if not store.client_file().is_file():
        raise ValueError(f"no Google OAuth client file at {store.client_file()} (see the README)")
    flow = InstalledAppFlow.from_client_secrets_file(str(store.client_file()), store.SCOPES,
                                                     autogenerate_code_verifier=True)
    result: dict[str, str] = {}
    expected: list[str] = []

    def app(environ, respond):
        query = {k: v[0] for k, v in parse_qs(environ.get("QUERY_STRING", "")).items()}
        text = "Nothing to do here."
        if query.get("state") == expected[0]:
            result.update(query)
            text = "Signed in. You can close this tab and return to the chat."
        respond("200 OK", [("Content-Type", "text/plain; charset=utf-8")])
        return [text.encode()]

    server = wsgiref.simple_server.make_server("127.0.0.1", 0, app, handler_class=_Quiet)
    flow.redirect_uri = f"http://127.0.0.1:{server.server_port}/"
    url, state = flow.authorization_url(access_type="offline", prompt="consent select_account")
    expected.append(state)

    def wait():
        deadline = time.time() + WAIT
        server.timeout = 1
        try:
            while not result and time.time() < deadline:
                server.handle_request()
            if "code" not in result:
                status[alias] = "sign-in was cancelled or timed out; link again"
                return
            flow.fetch_token(code=result["code"])
            store.add(alias, flow.credentials)
            status.pop(alias, None)
        except Exception as e:
            status[alias] = f"linking failed: {e}"
        finally:
            server.server_close()

    status[alias] = "waiting for sign-in"
    threading.Thread(target=wait, daemon=True).start()
    if open_browser:
        webbrowser.open(url)
    return url
