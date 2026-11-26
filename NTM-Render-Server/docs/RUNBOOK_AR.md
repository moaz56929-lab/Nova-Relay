# Runbook NTM Mesh 0.5.0

## 1. تشغيل Controller
```bash
./scripts/bootstrap.sh && ./scripts/run-local.sh
# or scripts/ntm-control start/status/stop
```
Dashboard: `http://127.0.0.1:8000`. Admin token from `.env`. First boot generates CA, signing key, telemetry key and master key.

## 2. HF private Dataset
- Create Private Dataset.
- Controller token Fine-grained Write scoped only to repo.
- Dashboard Storage: repo ID + Controller token, save/test.
- Controller publishes `mailbox/controller.json` with public key.
- Notebook gets separate scoped read/write token in Secrets.

## 3. Direct Node enrollment
- Create temporary one-use token.
- Use direct join helper/config and HTTPS Controller endpoint.
- Confirm request/proof and approve in Dashboard.
- Start `ntm-mesh run`; Node listens on peer port 7443 (TLS mutual).

## 4. Notebook mailbox enrollment
Follow `NTM-Library/CLOUD_NODE_GUIDE_AR.md`. `add_server()` writes encrypted request and proof; dashboard approval; `ntm-mesh run` polls for bundle.

## 5. Data/Network
- Dataset signed; offline node may keep cached state until TTL.
- Event batches signed and encrypted; Controller imports from storage.
- Peer TLS 1.3; ACL default-deny. Tunnel listeners loopback.
- Controller file vault AES-GCM; size limit and SHA-256 verification.

## 6. Remote tasks
Supported: system_info, collect_diagnostics, runtime_checkpoint (metadata only), hash_file (transfer folder, max 64MiB). Arbitrary shell is disabled.

## 7. Troubleshooting
- `ntm-mesh status --home ...` check enrollment, Dataset state, spool.
- HF private repo/token scope, Notebook Secrets, `mailbox/controller.json`, mailbox paths.
- Peer connectivity/NAT: no relay fallback yet; check reachable peer endpoint/port.
- Controller HTTPS reverse proxy: strip incoming `X-Forwarded-*`, set trusted `X-Forwarded-Proto=https`; do not expose Uvicorn directly.
