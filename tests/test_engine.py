from threatlens.engine import score
from threatlens.history import history


def test_unknown():
    assert score({"OTX": {"pulses": 0}, "VirusTotal": {"status": "No record"}})["score"] is None


def test_correlation():
    result = score({"VirusTotal": dict(malicious=5, suspicious=0),
                    "AbuseIPDB": dict(confidence=65)})
    assert result["score"] == 85
    assert result["severity"] == "Critical"
    assert score({"AbuseIPDB": dict(confidence=0)})["severity"] == "Low"


def test_storage(tmp_path):
    path = tmp_path / "cases.db"
    reports = [{"ioc": "example.org"}, {"ioc": "a.test"}]
    assert history("a", reports, path) == reports[::-1]
    assert history("b", path=path) == []
