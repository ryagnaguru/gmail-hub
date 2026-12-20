# Gmail Hub

A self-hosted [MCP](https://modelcontextprotocol.io) server that gives your assistant **several Gmail
accounts at once**. Search them all in one call, read threads, label, trash, draft and reply.

- **Local mode** (stdio): for desktop MCP clients on one computer.
- **Hosted mode** (HTTPS): a remote connector for claude.ai web, desktop and mobile.

This is not a shared service. You run your own copy with your own Google OAuth client, so your mail
passes through no one else's server. Not affiliated with Google or Anthropic.

## Install

**macOS / Linux**

```bash
curl -LsSf https://raw.githubusercontent.com/ryagnaguru/gmail-hub/main/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/ryagnaguru/gmail-hub/main/install.ps1 | iex
```

The installer sets up everything on your computer, then a wizard opens the right Google pages, picks up
the downloaded client file, signs in your accounts and adds Gmail Hub to Claude Desktop and Claude Code.

**Claude Desktop, no terminal:** download the `.mcpb` file from
[Releases](https://github.com/ryagnaguru/gmail-hub/releases), double-click it, choose your Google client
file, then ask the assistant to "link my work account".

Two steps cannot be automated, because Google requires you to do them yourself: creating your OAuth
client (once) and approving each mailbox.

## Google Cloud setup (both modes)

1. Create a project at https://console.cloud.google.com and enable the **Gmail API**.
2. Configure the OAuth consent screen (External) and add your addresses as test users.
3. Create an OAuth client ID:
   - local mode: type **Desktop app**, save the JSON as `~/.gmail-hub/credentials.json`
   - hosted mode: type **Web application** with these redirect URIs:
     `https://YOUR-HOST/auth/callback` and `https://YOUR-HOST/accounts/callback`

While the app is in "Testing", Google expires refresh tokens after 7 days. Publishing the app avoids
that; for personal use you will see an "unverified app" warning. `gmail.modify` is a *restricted*
scope, so offering one deployment to the public would require Google's verification and a security
assessment. That is why this project is self-hosted.

## Local mode

The installer above does this for you. To do it from a clone instead (needs
[uv](https://docs.astral.sh/uv/)):

```bash
git clone https://github.com/ryagnaguru/gmail-hub.git && cd gmail-hub
uv run gmail-hub setup
```

## Hosted mode

You need a host with HTTPS and a **persistent disk** (a small VM, a container host with a volume, or
your own machine behind a tunnel). Run exactly one instance.

`uv run gmail-hub setup --hosted` asks four questions and writes `.env` with a fresh key (or copy
`.env.example` by hand). Then:

```bash
docker compose up -d --build
```

Put your HTTPS proxy or tunnel in front of port 8000. In claude.ai, add a custom connector with the
URL `https://YOUR-HOST/mcp` and sign in with an allowed Google address. Then ask the assistant to
"link my work account"; it returns a one-time link (valid 10 minutes) to authorise that mailbox.

## Settings

| Variable | Meaning |
|---|---|
| `GMAIL_HUB_ALLOW_SEND` | `1` enables sending. Default: drafts only. |
| `GMAIL_HUB_KEY` | Encrypts stored tokens. Required when hosted. |
| `GMAIL_HUB_DIR` | Data folder (default `~/.gmail-hub`). |
| `GMAIL_HUB_DOWNLOADS` | Attachment folder, local mode (default `~/Downloads/gmail-hub`). |
| `GMAIL_HUB_BASE_URL` | Public HTTPS URL, hosted. |
| `GMAIL_HUB_ALLOWED_EMAILS` | Comma-separated Google addresses allowed to sign in, hosted. |
| `GMAIL_HUB_CLIENT_REDIRECTS` | Override allowed MCP client redirect URIs (default: Claude and localhost). |

## Tools

`list_accounts`, `search_mail`, `get_message`, `get_thread`, `list_labels`, `modify_labels`,
`trash_message`, `create_draft`, `reply`, `send_message` (if sending is enabled),
`download_attachment` (local), `link_account`, `unlink_account`.

Read [SECURITY.md](SECURITY.md) before hosting.

## Development

```bash
uv run pytest
```

MIT licensed.
