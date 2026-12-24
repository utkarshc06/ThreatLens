from unittest.mock import Mock

import pytest
from threatlens import providers
from threatlens.engine import investigate
from threatlens.relations import relationships


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(providers, "_until", {})
    monkeypatch.setattr(providers, "_cache", {})
    for key in providers.KEYS.values():
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("THREATFOX_API_KEY", "example-only")
    reply = {"query_status": "ok", "data": [{"ioc": "192.0.2.1:443", "ioc_type": "ip:port",
             "id": "fixture", "first_seen": "2026-01-12 17:00:00 UTC"}]}
    post = Mock(return_value=Mock(status_code=200, json=Mock(return_value=reply)))
    monkeypatch.setattr(providers.requests, "post", post)
    return post


def test_hash_only(client, monkeypatch):
    monkeypatch.delenv("THREATLENS_THREATFOX", raising=False)
    investigate("a"*32, live=True)
    monkeypatch.setenv("THREATLENS_THREATFOX", "1")
    investigate("a"*32)
    investigate("example.org", live=True)
    investigate("a"*40, live=True)
    client.assert_not_called()
    r = investigate("b"*64, live=True)
    client.assert_called_once()
    assert client.call_args.kwargs["json"] == {"query":"search_hash","hash":"b"*64}
    assert client.call_args.kwargs["timeout"] == (3, 8)
    assert not client.call_args.kwargs["allow_redirects"]
    assert r["score"] is None
    rel = relationships(r)
    assert rel["edges"][0]["target"] == "192.0.2.1"
    assert len(rel["timeline"]) == 1
