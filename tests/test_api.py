import pytest
from fastapi.testclient import TestClient
from threatlens.api import app, HOST, sessions


@pytest.fixture
def client(monkeypatch):
    sessions.clear()
    monkeypatch.delenv("THREATLENS_LIVE", raising=False)
    with TestClient(
        app,
        base_url="http://" + HOST,
        headers={"x-threatlens": "console", "x-mode": "Simulated"},
    ) as c:
        c.headers["x-session"] = c.post("/api/session").json()["token"]
        yield c


def test_scenario(client):
    data = client.post("/api/scenario").json()
    assert len(data["rows"]) == 18 and data["exposure"]["matched"] == 3
    assert len(data["cases"]) == 3 and data["loaded"]
    assert client.post("/api/scenario").status_code == 409
    assert client.get("/api/records/" + data["rows"][0]["id"]).json()["edges"]
    client.headers["x-session"] = client.post("/api/session").json()["token"]
    assert not client.get("/api/state").json()["rows"]


def test_boundaries(client, monkeypatch):
    for headers in [
        {"host": "example.org"},
        {"origin": "https://example.org"},
        {"x-mode": "Live"},
        {"x-threatlens": ""},
    ]:
        assert client.get("/api/state", headers=headers).status_code == 403
    monkeypatch.setenv("THREATLENS_LIVE", "1")
    monkeypatch.setenv("VT_API_KEY", "private-marker")
    assert "private-marker" not in client.get("/api/state").text
    assert (
        client.post(
            "/api/investigate",
            json={"value": "example.org"},
            headers={"x-mode": "Live"},
        ).status_code
        == 403
    )
    assert (
        client.post("/api/investigate", json={"value": "bad host"}).status_code == 422
    )
    assert client.post("/api/investigate", content=b"x" * 1100001).status_code == 413
