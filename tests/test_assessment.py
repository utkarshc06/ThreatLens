from datetime import datetime, timezone
from threatlens.assessment import score


def test_old_conflicting():
    r = score({"VirusTotal": {"malicious": 5, "last_analysis_date": 1},
               "AbuseIPDB": {"confidence": 0}})
    assert r["score"] == 38 and r["conflict"] and r["confidence"] == "Low"


def test_duplicates():
    r = score({"OTX": {"pulses": 2, "reports": [{"id": "same"}]*2}})
    assert r["score"] == 5 and r["coverage"] == "1/3"


def test_recent():
    now = datetime.now(timezone.utc)
    r = score({"VirusTotal": {"malicious": 5, "last_analysis_date": now.timestamp()},
               "AbuseIPDB": {"confidence": 40, "lastReportedAt": now.isoformat()}}, now=now)
    assert r["confidence"] == "High"
    assert score({}, "URL")["coverage"] == "0/1"
