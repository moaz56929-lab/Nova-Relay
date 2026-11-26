from fastapi.testclient import TestClient
from app.main import app


def test_dashboard_and_health():
    with TestClient(app, base_url="http://localhost") as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "NTM" in page.text
        health = client.get("/health")
        assert health.status_code == 200 and health.json()["status"] == "ok"
