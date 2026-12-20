"""Gmail message parsing and composing (no network, easy to test)."""
from __future__ import annotations

import base64
import html
import re
from email.message import EmailMessage
from email.utils import formataddr, getaddresses


def headers(msg: dict) -> dict:
    return {h["name"].lower(): h["value"] for h in msg.get("payload", {}).get("headers", [])}


def b64decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _walk(part: dict, out: dict) -> None:
    mime = part.get("mimeType", "")
    body = part.get("body", {})
    if part.get("filename"):
        out["attachments"].append({"filename": part["filename"], "mimeType": mime,
                                   "size": body.get("size", 0), "attachmentId": body.get("attachmentId")})
    elif mime in ("text/plain", "text/html") and body.get("data"):
        out[mime].append(b64decode(body["data"]).decode("utf-8", "replace"))
    for child in part.get("parts") or []:
        _walk(child, out)


def extract(msg: dict) -> tuple[str, list]:
    """Return (readable text, attachment list)."""
    out = {"text/plain": [], "text/html": [], "attachments": []}
    _walk(msg.get("payload", {}), out)
    if out["text/plain"]:
        return "\n".join(out["text/plain"]), out["attachments"]
    h = "\n".join(out["text/html"])
    h = re.sub(r"(?is)<(script|style).*?</\1>", "", h)
    h = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>", "\n", h)
    text = html.unescape(re.sub(r"<[^>]+>", "", h))
    return re.sub(r"\n{3,}", "\n\n", text).strip(), out["attachments"]


def summary(account: str, msg: dict) -> dict:
    h = headers(msg)
    return {"account": account, "id": msg["id"], "threadId": msg["threadId"],
            "from": h.get("from", ""), "to": h.get("to", ""), "subject": h.get("subject", ""),
            "date": h.get("date", ""), "labels": msg.get("labelIds", []), "snippet": msg.get("snippet", "")}


def full(account: str, msg: dict, max_chars: int) -> dict:
    text, attachments = extract(msg)
    return {**summary(account, msg), "cc": headers(msg).get("cc", ""), "body": text[:max_chars],
            "truncated": len(text) > max_chars, "attachments": attachments}


def compose(to: str, subject: str, body: str, cc: str = "", bcc: str = "", extra: dict | None = None) -> dict:
    m = EmailMessage()
    m["To"], m["Subject"] = to, subject
    if cc:
        m["Cc"] = cc
    if bcc:
        m["Bcc"] = bcc
    for k, v in (extra or {}).items():
        m[k] = v
    m.set_content(body)
    return {"raw": base64.urlsafe_b64encode(m.as_bytes()).decode()}


def reply_recipients(h: dict, me: str, reply_all: bool) -> tuple[str, str]:
    to = h.get("reply-to") or h.get("from", "")
    if not reply_all:
        return to, ""
    seen = {me.lower()} | {addr.lower() for _, addr in getaddresses([to])}
    cc = []
    for name, addr in getaddresses([h.get("to", ""), h.get("cc", "")]):
        if addr and addr.lower() not in seen:
            seen.add(addr.lower())
            cc.append(formataddr((name, addr)))
    return to, ", ".join(cc)
