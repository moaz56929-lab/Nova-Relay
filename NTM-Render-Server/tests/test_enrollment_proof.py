"""Token-scoped enrollment through the real FastAPI app (needs the server requirements installed)."""
import base64
import uuid

from fastapi.testclient import TestClient
from ntm_mesh.mesh import crypto, pki

from app.main import app, settings
import app.database as database
import app.mesh_routes as mesh_routes


def _client(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "admin_token", "test-admin")
    monkeypatch.setattr(settings, "trusted_hosts", "localhost,127.0.0.1,testserver")
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "proof.db"))
    monkeypatch.setattr(settings, "master_key_file", str(tmp_path / "master.key"))
    database._db = None
    mesh_routes.reset_mesh()
    return TestClient(app, base_url="http://localhost"), {"Authorization": "Bearer test-admin"}


def test_enrollment_token_proof_approval_bundle_and_sync(tmp_path, monkeypatch):
    client, admin = _client(tmp_path, monkeypatch)
    tok = client.post("/api/v1/enroll-tokens", headers=admin, json={"label": "t", "ttl_minutes": 5}).json()["token"]
    idk, idpub = crypto.gen_ed25519()
    _, csr = pki.make_node_tls("proof-node")
    body = {"node_id": str(uuid.uuid4()), "name": "proof-node", "server_type": "private", "internal_address": "10.10.0.7",
            "peer_port": 7443, "csr_pem": csr, "identity_payload": {"identity_type": "ed25519", "ed25519_public_key": idpub}}
    assert client.post("/api/v1/enrollments", json=body).status_code == 401                      # no token
    created = client.post("/api/v1/enrollments", json=body, headers={"X-Enroll-Token": tok})
    assert created.status_code == 202
    assert client.post("/api/v1/enrollments", json=body, headers={"X-Enroll-Token": tok}).status_code == 401   # one use
    rid, challenge, claim = created.json()["request_id"], created.json()["challenge"], created.json()["claim_secret"]
    assert client.post(f"/api/v1/enrollments/{rid}/approve", headers=admin).status_code == 409   # no proof yet
    bad = client.post(f"/api/v1/enrollments/{rid}/verify", headers={"X-Claim-Secret": claim}, json={"signature": base64.b64encode(b"x" * 64).decode()})
    assert bad.status_code == 401
    sig = base64.b64encode(idk.sign(challenge.encode())).decode()
    assert client.post(f"/api/v1/enrollments/{rid}/verify", headers={"X-Claim-Secret": claim}, json={"signature": sig}).status_code == 200
    assert client.get(f"/api/v1/enrollments/{rid}/bundle", headers={"X-Claim-Secret": claim}).status_code == 202   # pending
    assert client.post(f"/api/v1/enrollments/{rid}/approve", headers=admin).status_code == 200
    bundle = client.get(f"/api/v1/enrollments/{rid}/bundle", headers={"X-Claim-Secret": claim})
    assert bundle.status_code == 200 and bundle.json()["overlay_ip"].startswith("10.77.")
    assert client.get(f"/api/v1/enrollments/{rid}/bundle", headers={"X-Claim-Secret": claim}).status_code == 410   # one shot
    node_token = bundle.json()["node_token"]
    sync = client.post("/api/v1/node/sync", headers={"X-Node-Token": node_token}, json={"dataset_version": 0, "events": []})
    assert sync.status_code == 200 and "dataset" in sync.json()
    nodes = client.get("/api/v1/mesh/nodes", headers=admin).json()["nodes"]
    assert nodes[0]["name"] == "proof-node" and nodes[0]["online"]
    database._db = None
    mesh_routes.reset_mesh()


def test_admin_endpoints_require_admin_and_api_map_lists_routes(tmp_path, monkeypatch):
    client, admin = _client(tmp_path, monkeypatch)
    assert client.get("/api/v1/mesh/nodes").status_code == 401
    assert client.get("/api/v1/mesh/stats", headers={"X-Node-Token": "x"}).status_code == 401
    routes = client.get("/api/v1/mesh/api-map", headers=admin).json()["routes"]
    assert any(r["path"] == "/api/v1/node/sync" and r["auth"] == "node" for r in routes)
    assert any(r["path"] == "/api/v1/mesh/acl" and r["auth"] == "admin" for r in routes)
    feed = client.get("/api/v1/mesh/api-requests", headers=admin).json()["requests"]
    assert any(x["verdict"] == "denied" for x in feed)                       # the 401s above were classified
    mesh_routes.reset_mesh()
    database._db = None


def test_tld_dns_tunnel_acl_and_dataset_via_api(tmp_path, monkeypatch):
    client, admin = _client(tmp_path, monkeypatch)
    assert client.post("/api/v1/mesh/tlds", headers=admin, json={"tld": "com"}).status_code == 422
    assert client.post("/api/v1/mesh/tlds", headers=admin, json={"tld": "corp"}).status_code == 201
    assert client.post("/api/v1/mesh/dns", headers=admin, json={"name": "x.nope", "type": "A", "value": "10.77.0.9"}).status_code == 422
    assert client.post("/api/v1/mesh/dns", headers=admin, json={"name": "app.corp", "type": "A", "value": "10.77.0.9"}).status_code == 201
    r = client.get("/api/v1/mesh/dns/resolve", headers=admin, params={"name": "app.corp"}).json()
    assert r["rcode"] == "NOERROR" and r["answers"][0]["value"] == "10.77.0.9"
    assert client.get("/api/v1/mesh/dns/resolve", headers=admin, params={"name": "google.com"}).json()["rcode"] == "REFUSED"
    assert client.get("/api/v1/mesh/dataset", headers=admin).json()["current"] >= 1
    mesh_routes.reset_mesh()
    database._db = None
