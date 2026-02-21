from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_read_main():
    response = client.get("/")
    assert response.status_code == 200
    assert "Welcome to the Unified Threat Intelligence" in response.json()["message"]

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}

def test_get_threats():
    response = client.get("/api/threats")
    assert response.status_code == 200
    data = response.json()
    assert "alerts" in data
    assert "incidents" in data
    assert "total_alerts" in data
    assert isinstance(data["alerts"], list)
    assert isinstance(data["incidents"], list)

def test_block_ip():
    ip_to_block = "1.2.3.4"
    response = client.post(f"/api/response/block-ip/{ip_to_block}")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["target"] == ip_to_block

