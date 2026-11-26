# NTM Architecture 0.5.0

- `NTM-Library`: Python package, node identity, enrollment, Agent, mutual TLS 1.3 peer transport, signed state, DNS application resolver, TCP service proxy, event spool, Dataset mailbox and allowlisted tasks.
- `NTM-Mesh-Server`: FastAPI Controller, SQLite registry, enrollment tokens/proofs/approval, signed network state, event ledger, topology, alerts, Dataset backend and dashboard.
- `agent/ntm_agent.py`: periodic heartbeat/sync, peer health pings, local listeners, event spool, signed/encrypted Dataset transport when direct controller URL is unavailable, and allowlisted remote task execution.

## Trust/transport

- Controller HTTPS API uses node/admin credentials. Production remote HTTP is rejected; reverse proxy must provide HTTPS and sanitized forwarding headers.
- Peer data plane uses TLS 1.3 mutual certs. Certificate CN Node ID is checked against signed Dataset membership; revoked fingerprints are rejected.
- Enrollment uses a one-use token, Ed25519 challenge proof and administrator approval.
- Dataset mailbox enrollment uses X25519 ephemeral encryption + HKDF-SHA256 + AES-GCM; requests/proofs/approved bundles are encrypted for the intended recipient.
- Node status/tasks/results use node/controller signatures and AES-GCM encryption.

## Storage

- HF Dataset is private asynchronous archive/mailbox, not a live broker.
- Controller HF token stays Controller-side; Notebook uses a separate repo-scoped token in runtime secrets.
- Node event batches are sealed and signed; Controller ingests/replays.
- Controller file vault encrypts data at rest using AES-GCM master key and verifies SHA-256 on download.

## Capabilities

- Real peer ping/echo and TCP service tunnel; application DNS resolver, not system DNS.
- Topology/radar uses node registry, tunnels, actual events and agent-reported peer health. Throughput is a measured delta of agent byte counters.
- Remote task types: system_info, collect_diagnostics, runtime_checkpoint metadata, hash_file. No arbitrary shell.

## Not complete
Provider lifecycle API adapters, true notebook kernel checkpoint/restore, NAT traversal/relay, direct peer file transfer, system DNS integration, controller-driven OS firewall, full RBAC/password sessions, and independent security review.
