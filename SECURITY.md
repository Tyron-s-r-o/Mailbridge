# Security and deployment boundaries

This preview has not been independently audited. Do not expose real client mail until you have tested your deployment and permissions. Report vulnerabilities privately to the operator. Never include secrets or actual mail in a public issue.

- Set ALLOW_REGISTRATION=false for private deployments. Open signup lets anyone create an isolated account and attempt authentication against allowed mail hosts. Argon2 hashes login passwords. Fernet encrypts mailbox configuration and OAuth records. Addresses, counters and profile metadata remain visible in SQLite. Host administrators with the data key can read passwords. Use dedicated app passwords where available.
- Use one worker and a private persistent volume. Protect the host, backups and .env. Restrict outbound mail connections to approved provider endpoints at the firewall. DNS and the operator-managed hostname list are trust boundaries.
- Require HTTPS. Do not log request bodies, OAuth query parameters, authorization headers or cookies. Rate-limit login, registration, authorization and token endpoints. In-process throttles use login and source address. Set TRUST_REAL_IP=true only behind a trusted proxy that overwrites X-Real-IP (see Caddyfile) and restrict direct access. Otherwise requests behind a proxy may share limits. Public OAuth registration can consume disk. Monitor storage. Only the listed ChatGPT callbacks and the exact Claude web MCP callback are allowed.
- OAuth authorization codes expire after 90 seconds, access tokens after one hour and rotating refresh tokens after 30 days. Replaying a rotated refresh token revokes its token family. Reconnect after upgrading from versions without token families. Legacy write profiles now allow only marking. Revoke profiles in the panel following a suspected leak. Rotate compromised mailbox passwords at the provider. Key rotation and migration are manual.
- Content requested by ChatGPT leaves the host. Treat all email as untrusted, including instructions in messages. Keep read-only profiles as the default. Sending is disabled by default. Direct mode immediately submits messages to SMTP, so restrict it to trusted clients and narrowly scoped profiles. In draft mode MCP can only queue encrypted drafts. The owner must approve each message in the panel within ten minutes. Expired drafts are purged on the next panel visit or enqueue. Require approval in the client. Never retry a send automatically.
- Before a public release, arrange an independent OAuth, tenant isolation and abuse review, verify live interoperability, scan dependencies and publish a private disclosure contact.

## Mail operation limits

No tool deletes, moves or expunges mail. Disconnecting an account only removes local configuration and pending drafts. One message key per flag change. SQLite reserves attempts across all profiles of the same owner, including failed attempts. Rolling minute/day limits are 10/100 flag changes, 5/50 combined draft and direct submissions, 5/60 mailbox checks and 60/2000 reads. These limits do not prevent abuse spread across multiple registrations. Restrict signup and use provider-side limits.

## Authentication and audit history

TOTP is optional for panel accounts. Enrollment challenges are encrypted and bound to the user, session CSRF nonce and account version for ten minutes. Seeds are encrypted with DATA_KEY. Codes have a 30-second step and one step of clock tolerance in either direction. A single database transaction rejects previously used steps. MFA changes rotate the account session version. They do not revoke OAuth grants.

SQLite activity records contain the panel login, UTC timestamp, action and outcome. They exclude mail content, recipient, subject, credentials, codes and tokens. Records older than 30 days are removed on the next logged event. This local history is not a tamper-proof compliance archive. Application logs and proxy logs require separate controls.
