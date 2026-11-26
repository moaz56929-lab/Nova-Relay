from fastapi.testclient import TestClient
from app.main import app, settings
import app.database as database

def test_admin_enroll_heartbeat_and_revoke(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "admin_token", "unit-test-admin-secret")
    monkeypatch.setattr(settings, "trusted_hosts", "localhost,127.0.0.1,testserver")
    monkeypatch.setattr(settings, "database_path", str(tmp_path/"api.db"))
    database._db = None
    client=TestClient(app, base_url="http://localhost")
    admin={"Authorization":"Bearer unit-test-admin-secret"}
    created=client.post("/api/v1/nodes",headers=admin,json={"name":"test-node","role":"worker"})
    assert created.status_code==201
    data=created.json()
    token=data["node_token"]
    node_id=data["node"]["id"]
    assert "token_hash" not in data["node"]
    beat=client.post("/api/v1/nodes/heartbeat",headers={"X-Node-Token":token},
                     json={"metadata":{"agent_version":"test"}})
    assert beat.status_code==200
    assert client.get("/api/v1/overview",headers=admin).json()["nodes_active"]==1
    revoked=client.delete(f"/api/v1/nodes/{node_id}",headers=admin)
    assert revoked.status_code==200
    assert client.post("/api/v1/nodes/heartbeat",headers={"X-Node-Token":token},
                       json={"metadata":{}}).status_code==401
    database._db = None
