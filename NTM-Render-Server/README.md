# NTM Mesh Control Plane — 0.6.0 development package

This service is the NTM control-plane prototype: enrollment, node inventory, management API, dashboard, and signaling/metadata functions.

## Local run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install ./vendor/NTM-Library
cp .env.example .env
# Edit .env and set a long random NTM_ADMIN_TOKEN.
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. Dashboard authentication uses the admin token.

## Render

The root `render.yaml` describes a Web Service deployment. When deploying this folder as its own repository, use:
- Build: `pip install -r requirements.txt && pip install ./vendor/NTM-Library`
- Start: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Health: `/health`

Set `NTM_ADMIN_TOKEN` as a secret. Create a node token using `POST /api/v1/nodes` with admin Bearer auth; the returned `node_token` is shown only once. Set `NTM_TRUSTED_HOSTS` to your exact Render hostname if the default host validation rejects requests.

**Persistence warning:** this version uses SQLite and local key files. Render's ephemeral filesystem can lose database/master-key state on redeploy or restart. Do not use this deployment for durable production data without attaching persistent storage and verifying the key/database paths, or migrating to a managed database and durable key storage. Free Render services may sleep and are not an always-on relay guarantee.

## Protocol status

The vendored library includes NTM Native Protocol v1 primitives (signed ephemeral exchange, X25519/HKDF session-key derivation, AES-GCM frame protection, strict replay rejection, and transport selection). These primitives are tested, but a full peer-to-peer tunnel negotiation, direct-path discovery/NAT traversal, and an encrypted data-plane relay are **not yet integrated end-to-end** in this release.

Existing controller tunnel configuration endpoints are retained for compatibility; they are management records, not proof of an active NTM encrypted tunnel.
