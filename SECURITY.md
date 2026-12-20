# Security

This server holds refresh tokens with read/write/send access to mailboxes. Treat it like a password vault.

- Self-host it for yourself. Everyone in `GMAIL_HUB_ALLOWED_EMAILS` can use **every** linked account.
- Hosted mode requires HTTPS, Google sign-in, a verified allow-listed address, and token encryption.
- Sending is off unless `GMAIL_HUB_ALLOW_SEND=1`. Trash and label changes are still available.
- Email is untrusted input: a message can try to instruct your assistant (prompt injection).
  Keep tool approval on for anything that writes.
- If a host or key is compromised, revoke access at https://myaccount.google.com/permissions
  and delete the OAuth client secret in Google Cloud.

Report vulnerabilities through GitHub's private reporting (Security tab) if it is enabled.
Otherwise open an issue asking for a private contact, without any details of the problem.
