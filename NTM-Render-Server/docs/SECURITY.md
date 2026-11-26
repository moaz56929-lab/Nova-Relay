# Security notes / ملاحظات أمنية

- Admin auth is a high-entropy bearer token. Bootstrap creates a random token in the local `.env`; no password is hard-coded in source.
- Bind to loopback by default. Use HTTPS only if an administrator deliberately deploys behind a trusted TLS proxy/private network.
- Nodes authenticate with individual bearer tokens. The database stores only SHA-256 token digests. Rotation and revocation invalidate prior credentials.
- Enrollment requires a valid Ed25519 public key and a proof-of-possession signature over a one-time challenge (15-minute expiry). Administrator approval is a separate required step. The private identity key is not currently used as the node's ongoing transport credential; the issued bearer token remains the current node credential.
- Private enrollment keys are local, created exclusively, and chmod 0600. The identity file should be treated as a secret.
- Encryption uses AES-GCM in the existing secret helper; master key is a separate file. Do not put it in the archive or source control.
- Rate limiting is a per-client process-local limiter; it is not a distributed control or a substitute for upstream protections.
- WebSocket status requires the admin token in the first message (not a query parameter).
- No automatic outbound sync/cloud backup is included. No shell execution is available.
- The dashboard stores the admin token in JavaScript memory only. Clear/close the tab to discard it.
- Logs and event metadata should not contain tokens, passwords, or private keys.

The source archive originally included a populated `.env`, a SQLite database, and Git history. This release removes those artifacts. Rotate any secret from the original archive that was previously active. Review the source before pushing to GitHub.

Not a formal audit. Review deployment-specific configuration and run security testing before exposing any service beyond a trusted host.

## 0.5.0 additions
- Peer network continues to require TLS 1.3 mutual certificates, CA validation, and Node ID pinning against signed network state.
- Controller HF token remains Controller-only; it is no longer included in enrollment bundle or node sync response.
- Private Dataset mailbox enrollment uses X25519 ephemeral shared secret, HKDF-SHA256, and AES-256-GCM. Requests and approved bundles are encrypted to the recipient key. Mailbox public key is published in `mailbox/controller.json`.
- Dataset status reports and task results are encrypted and signed. Controller checks node signature and report freshness. Mailbox-node task payloads are encrypted to the node's pinned X25519 mailbox key; direct nodes use the legacy shared telemetry key envelope.
- Remote tasks are allowlisted. No arbitrary shell or code execution. Hash task is scoped to a transfer directory and capped at 64 MiB.
- File Vault encrypts stored file bytes with AES-256-GCM using the local master key; downloads verify SHA-256.
- Production mode rejects remote HTTP unless HTTPS or a trusted reverse-proxy `X-Forwarded-Proto=https` is present. The proxy must strip client-supplied forwarding headers and set its own. HSTS is emitted on secure requests.

## Remaining security limitations
- Shared network telemetry encryption key is delivered to each approved node; a compromised node may decrypt network telemetry/task envelopes intended for the network. Task messages are currently sealed with this shared key, not unique per-node encryption keys.
- Dataset write token in a notebook is a repo-scoped secret and can be abused to corrupt/write files if the runtime is compromised. It is not the Controller token.
- Admin authentication is a single bearer token; no RBAC, MFA, password session, or recovery workflow.
- API rate limiting is process-local. No external WAF/distributed limiter.
- Provider lifecycle adapters, relay/NAT traversal, host firewall remote enforcement, kernel checkpoint/restore are incomplete.
- No penetration test, cryptographic review, or public production deployment validation.
- Notebook enrollment requires pinning the Controller X25519 mailbox public key copied from the Dashboard. The Node rejects a Dataset `controller.json` key that differs from the configured pin. This is trust-on-explicit-pin, not trust-on-first-use.
