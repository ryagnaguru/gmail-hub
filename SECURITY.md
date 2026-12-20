# Security

This server holds refresh tokens with read/write/send access to mailboxes. Treat it like a password vault.

- One copy serves one person. Do not share your hosted copy; others should run their own.
- Hosted mode requires HTTPS, Google sign-in by the verified owner address, and token encryption.
- New clients can register or be approved only during a pairing window (`gmail-hub pair`). Never approve a
  consent page you did not start yourself.
- A link to add a mailbox only works for the address it was made for.
- Sending is off unless `GMAIL_HUB_ALLOW_SEND=1`. Trash and label changes are still available.
- Email is untrusted input: a message can try to instruct your assistant (prompt injection).
  Keep tool approval on for anything that writes.
- If a host or key is compromised, revoke access at https://myaccount.google.com/permissions
  and delete the OAuth client secret in Google Cloud.

Report vulnerabilities through GitHub's private reporting (Security tab) if it is enabled.
Otherwise open an issue asking for a private contact, without any details of the problem.
