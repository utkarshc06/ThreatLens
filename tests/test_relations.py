from threatlens.engine import investigate
from threatlens.relations import relationships


def test_structural_only():
    r = relationships(investigate("https://example.org/a"))
    assert r["edges"][0]["target"] == "example.org" and not r["timeline"]
    assert relationships(investigate("unknown.test"))["edges"] == []


def test_provenance():
    report = investigate("example.org")
    report["providers"]["VirusTotal"].update(dns=[dict(type="A", value="192.0.2.1")]*2,
                                            last_dns_records_date=1000, creation_date=100)
    r = relationships(report)
    assert len(r["edges"]) == 1 and r["edges"][0]["source"] == "VirusTotal"
    assert r["timeline"][0]["observation"] == "Registration"
    assert r["edges"][0]["time"] == r["timeline"][1]["time"]
