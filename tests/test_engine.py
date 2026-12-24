from threatlens.engine import score
from threatlens.history import SessionHistory


def test_unknown():
    assert score({"OTX": {"pulses": 0}, "VirusTotal": {"status": "No record"}})["score"] is None


def test_correlation():
    result = score({"VirusTotal": dict(malicious=5, suspicious=0),
                    "AbuseIPDB": dict(confidence=65)})
    assert result["score"] == 85
    assert result["severity"] == "Critical"
    assert score({"AbuseIPDB": dict(confidence=0)})["severity"] == "Low"


def test_storage():
    first, second = SessionHistory(), SessionHistory()
    reports = [{"ioc": "example.org"}, {"ioc": "a.test"}]
    first.save(reports)
    assert first.recent() == reports[::-1]
    assert second.recent() == []
    first.save([{"ioc": str(i)} for i in range(201)])
    assert len(first.recent()) == 200
    assert first.recent()[-1]["ioc"] == "1"
