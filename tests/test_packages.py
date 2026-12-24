from test_api import client


def test_case_pdf(client):
    s = client.post("/api/scenario").json()
    cid = s["cases"][0]["id"]
    res = client.post(
        "/api/cases",
        json=dict(title="test", status="Investigating", ids=[s["rows"][0]["id"]]),
    )
    assert res.status_code == 200
    args = dict(target="case", case_id=cid, format="pdf")
    assert client.post("/api/export", json=args).content.startswith(b"%PDF")
    args["format"] = "json"
    assert client.post("/api/export", json=args).json()["mode"] == "Simulated"
    client.headers["x-session"] = client.post("/api/session").json()["token"]
    assert client.post("/api/export", json=args).status_code == 404


def test_uploads(client, monkeypatch):
    from unittest.mock import Mock

    forbidden = Mock(side_effect=AssertionError("external request"))
    monkeypatch.setattr("threatlens.providers.requests.get", forbidden)
    monkeypatch.setattr("threatlens.providers.requests.post", forbidden)
    assert client.post("/api/batch", content=b"ioc\nexample.org\n").json() == [
        "example.org"
    ]
    assert client.post("/api/batch", content=b"invalid").status_code == 422
    rid = client.post("/api/investigate", json={"value": "192.0.2.42"}).json()["id"]
    assert (
        client.post("/api/events", content=b"src,host\n192.0.2.42,LAB\n").json()[
            "total"
        ]
        == 1
    )
    body = dict(mapping={"source_ip": "src", "hostname": "host"})
    assert client.post("/api/match", json=body).json()["matched"] == 1
    args = dict(target="records", format="json", ids=[rid], full=True)
    assert client.post("/api/export", json=args).json()["investigations"][0][
        "exposure"
    ]["hosts"] == ["LAB"]
    assert client.post("/api/clear", json={}).status_code == 200
    assert not client.get("/api/state").json()["exposure"]
    forbidden.assert_not_called()
