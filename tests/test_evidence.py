from threatlens.evidence import local_facts
from threatlens.providers import parse


def test_metadata():
    a = dict(last_dns_records=[dict(type="A", value="192.0.2.1")],
             last_analysis_results={"Example": dict(category="malicious", result="fixture")},
             popular_threat_classification=dict(suggested_threat_label="fixture"),
             last_https_certificate={"issuer": {"CN": "Example"}}, secret="ignored")
    result = parse("VirusTotal", {"data": {"attributes": a}})
    assert result["dns"][0]["value"] == "192.0.2.1"
    assert result["vendors"][0]["vendor"] == "Example"
    assert "secret" not in result and "malicious" not in result


def test_structure():
    f = local_facts("URL", "http://192.0.2.1:8000/verify")
    assert len(f["lexical_flags"]) == 3
    assert local_facts("IPv6", "::1")["scope"] == "Non-global"
    assert local_facts("SHA-1", "f"*40)["bits"] == 160


def test_report_privacy():
    a = {"abuseConfidenceScore": 2, "reports": [{"categories": [18], "comment": "private"}]}
    assert parse("AbuseIPDB", {"data": a})["reports"] == [{"categories": [18]}]
