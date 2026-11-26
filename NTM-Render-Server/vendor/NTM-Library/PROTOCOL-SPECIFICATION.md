# NTM Native Protocol v1 — Implemented primitives

## Envelope

JSON envelope fields: protocol (`NTM-Native`), version (1), tunnel_id, source_node, destination_node, kind, sequence, created_at, ciphertext.

## Identity and handshake primitives

An ephemeral X25519 public key is signed by the node's Ed25519 identity over the node id, ephemeral public key, tunnel id, nonce, protocol and version. `verify_ephemeral()` verifies this transcript. The caller must obtain the identity public key from a trusted enrollment/registry, and must enforce nonce freshness and bind the tunnel to an authorized pair.

`derive_session_keys()` uses X25519 shared secret and HKDF-SHA256 with tunnel-id salt and protocol context to derive distinct initiator/responder keys.

## Frame protection

`SecureChannel` uses AES-256-GCM with sequence-derived 12-byte nonce and authenticated envelope metadata. It rejects duplicate and out-of-order frames (strict monotonic sequencing), wrong tunnel/address, and oversized payloads. Separate keys are required per direction.

## Transport selection

`TransportSelector.select()` chooses among advertised adapters in preference order WSS, HTTPS, TCP-TLS, QUIC, or enforces an explicit request. It does not open sockets itself.

## Not implemented as end-to-end functionality yet

- Full tunnel negotiation/control-plane endpoints.
- Live peer WebSocket relay.
- Direct connectivity/NAT traversal.
- Transport migration preserving an active session.
- OS-level virtual interfaces (intentionally not VPN).
- Automatic key rotation and robust sliding replay window.

These are explicit remaining engineering milestones, not implied by this primitive module.
