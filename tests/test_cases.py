import pytest
from threatlens.history import SessionHistory
from threatlens.cases import build_case, snapshot
from threatlens.engine import investigate


def test_cases():
    store = SessionHistory()
    items = snapshot([investigate("example.org")], None)
    c = build_case("DNS", items, "Open", "verify", "")
    store.save_case(c)
    items.clear()
    saved = store.cases("Simulated")[0]
    assert saved["evidence"] and not store.cases("Live")
    assert not SessionHistory().cases("Simulated")
    with pytest.raises(ValueError):
        build_case("DNS", saved["evidence"], "Closed", "", "", saved)
    updated = build_case("DNS", saved["evidence"], "Closed", "done", "Benign", saved)
    store.save_case(updated)
    assert store.cases("Simulated") == [updated]
    assert updated["id"] == c["id"]


def test_mixed():
    r = investigate("example.org")
    with pytest.raises(ValueError):
        build_case("test", snapshot([r, dict(r,mode="Live")],None),"Open","","")
