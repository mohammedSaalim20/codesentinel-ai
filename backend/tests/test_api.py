from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["backend"] == "python-fastapi"


def test_protected_route_requires_auth():
    response = client.get("/api/repositories")
    assert response.status_code == 401
    assert "error" in response.json()


def test_login_requires_credentials():
    response = client.post("/api/auth/login", json={"username": "", "password": ""})
    assert response.status_code == 400
    assert "error" in response.json()


def test_ingest_rejects_missing_repo_name():
    response = client.post("/api/ingest/results", json={"findings": []})
    assert response.status_code == 400
    assert "error" in response.json()