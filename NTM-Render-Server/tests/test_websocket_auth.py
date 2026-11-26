from fastapi.testclient import TestClient
from app.main import app, settings
import app.database as database


def test_websocket_requires_admin_token(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "admin_token", "ws-test-token")
    monkeypatch.setattr(settings, "trusted_hosts", "localhost,127.0.0.1,testserver")
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "ws.db"))
    database._db = None
    with TestClient(app, base_url="http://127.0.0.1") as client:
        rejected = False
        try:
            with client.websocket_connect("/ws/status", headers={"Host":"localhost"}) as ws:
                ws.send_text("wrong-token")
                ws.receive_text()
        except Exception:
            rejected = True
        assert rejected
        with client.websocket_connect("/ws/status", headers={"Host":"localhost"}) as ws:
            ws.send_text("ws-test-token")
            assert ws.receive_json()["type"] == "authenticated"
    database._db = None
