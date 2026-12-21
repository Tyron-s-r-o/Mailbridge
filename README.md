# Mailbridge

Self-hosted IMAP and SMTP tools for ChatGPT over Streamable HTTP MCP. Early preview, Slovak user interface. Keep deployments private until independently reviewed.

## Installation

Use a dedicated HTTPS hostname pointing at a Debian server with Docker Compose v2 and OpenSSL. Run from the repository root.

```sh
sh setup.sh
nano .env
docker compose up -d --build
```

Set PUBLIC_URL to the exact HTTPS origin without a path. Set MAIL_HOSTS to comma-separated trusted IMAP and SMTP hostnames. Check the actual cluster in your hosting panel. Only enable servers you trust with mailbox credentials. TLS certificate validation is mandatory. IMAP uses 993 and SMTP uses 465 or STARTTLS on 587. Both must accept the same email address and password.

Use the supplied Caddyfile as an example for a host reverse proxy. Replace the hostname and proxy the entire origin including /.well-known and OAuth routes. Proxy to 127.0.0.1:18473. If you change MAILBRIDGE_PORT, update the proxy too. Keep this port private. Apply request rate limits at the edge before exposing the service. Back up the maildata volume and .env separately. Never regenerate DATA_KEY while retaining the database.

Public signup is disabled by default. To enable it set ALLOW_REGISTRATION=true and recreate the container. Users can register at /?register. No email verification is performed. Set ALLOW_REGISTRATION=false and recreate the container to close signup. Existing configurations without the variable default to closed. For manual provisioning use `docker compose exec mail python store.py alice`. The account command prompts for a password. Running it for an existing user resets their password, signs them out and removes their profiles but keeps their mailboxes. Use a separate login per person.

## Connect

1. Sign in at PUBLIC_URL. Add a mailbox. Connection checks authenticate against both servers without sending mail. Refresh updates the INBOX counters. Set the optional sent folder only if SMTP does not archive automatically.
2. Create a named profile for selected accounts or all current and future accounts. Marking and drafting are separate, opt-in permissions. Draft mode requires confirmation within ten minutes. Direct mode sends immediately without a Mailbridge prompt, including replies. Removing then adding a mailbox creates a new ID, so recreate any specific profiles for it.
3. Open ChatGPT Plugins or Claude Connectors using the panel buttons. Paste the copied PUBLIC_URL/mcp into a custom MCP connection and use OAuth with automatic registration (DCR). Sign in and approve the intended profile. The endpoint is shared, the authorization grants access to one profile. Revoke a profile to invalidate all its grants.
4. Test listing accounts and searching with a disposable mailbox first. Keep write confirmations enabled in ChatGPT. See SECURITY.md for quotas and proxy configuration.

Search is live, per folder, with server-dependent UTF-8 support. Reading uses PEEK and returns text and attachment names for messages up to 32 MB. Use read_attachment with the 1-based attachment_index from read_mail to extract PDF text one page at a time or read TXT and CSV. Each response returns up to 16,000 characters from offset. Scanned PDFs require OCR, which is not included. Replies target From, not Reply-To. Sending supports one recipient, plain text and up to five files totaling 10 MiB. For send_mail and reply_mail pass attachments as a list of objects with filename and content_base64 or message_key, attachment_index and optional folder from the same mailbox. No server paths or remote URLs are accepted. Drafts retain encrypted copies for approval. Inline file transfer depends on client and proxy request limits. Check the mailbox before retrying uncertain deliveries.

## Development

Python 3.12. Install requirements.txt in a virtual environment and run pytest. Tests use disposable data and simulated mail servers. See SECURITY.md before deployment. Licensed under MIT.

## Two-factor authentication and activity

In **Bezpečnosť**, open **Dvojfaktorové overenie** and enter the panel password. Scan the locally generated QR in a TOTP app. Confirm within ten minutes with the password and a fresh six-digit code. Use a new code for every login or deactivation. Keep the system clock synchronized. Web sessions on other devices expire after the change. Existing MCP grants remain valid until revoked.

After verifying the owner's identity out of band, the operator can run `docker compose exec mail python store.py alice --reset-mfa`. This replaces the password, clears MFA and revokes all profiles. Re-enroll and recreate profiles afterwards. Ordinary password resets preserve MFA.

Open **História aktivity** for the most recent 50 events over 30 days. Run `sh check-server.sh` on Debian to check prerequisites without credentials.
