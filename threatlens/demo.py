"""Explicit fictional observations. No inference from an arbitrary input."""

from datetime import datetime, timezone

# value: (malicious votes, suspicious votes, abuse confidence, pulse count)
FIXTURES = {
    "192.0.2.42": (5, 2, 86, 2),
    "198.51.100.24": (3, 1, 52, 1),
    "203.0.113.17": (0, 0, 0, 0),
    "192.0.2.18": (1, 0, 8, 0),
    "2001:db8::1": (2, 1, 35, 0),
    "2001:db8::42": (4, 1, 74, 1),
    "login.example.org": (5, 2, None, 1),
    "relay.example.net": (3, 0, None, 1),
    "files.example.com": (2, 2, None, 0),
    "docs.example.org": (0, 0, None, 0),
    "https://login.example.org/verify": (6, 1, None, 0),
    "https://files.example.com/update": (4, 0, None, 0),
    "https://example.org/sample": (0, 0, None, 0),
    "a" * 32: (2, 1, None, 0),
    "b" * 40: (0, 0, None, 0),
    "c" * 64: (7, 1, None, 2),
    "d" * 64: (3, 0, None, 0),
}
STAMP = "2026-01-12T08:00:00+00:00"
DNS = {
    "login.example.org": "192.0.2.42",
    "relay.example.net": "198.51.100.24",
    "files.example.com": "2001:db8::42",
    "docs.example.org": "203.0.113.17",
}


def simulate(name, kind, value):
    if name == "ThreatFox":
        return {"status": "Live opt-in only"}
    if (name == "AbuseIPDB" and not kind.startswith("IP")) or (
        name == "OTX" and kind == "URL"
    ):
        return {"status": "Unsupported"}
    if value not in FIXTURES:
        return {"status": "No record"}
    m, s, abuse, pulses = FIXTURES[value]
    if name == "VirusTotal":
        votes = (
            ["malicious"] * m
            + ["suspicious"] * s
            + ["harmless"] * 4
            + ["undetected"] * 2
        )
        fields = dict(
            malicious=m,
            suspicious=s,
            harmless=4,
            undetected=2,
            last_analysis_date=STAMP,
            vendors=[
                {"vendor": f"Lab engine {i:02}", "category": v}
                for i, v in enumerate(votes, 1)
            ],
        )
        if kind.startswith("IP"):
            fields.update(country="US", asn=64500, as_owner="Example Network")
        if value in DNS:
            fields.update(
                registrar="Example Registrar",
                last_dns_records_date=STAMP,
                dns=[
                    {"type": "AAAA" if ":" in DNS[value] else "A", "value": DNS[value]},
                    {"type": "NS", "value": "ns.example.org"},
                ],
            )
        if value == "c" * 64:
            fields.update(
                meaningful_name="training-fixture.exe",
                size=24576,
                classification={"suggested_threat_label": "Synthetic.Lab"},
            )
    elif name == "AbuseIPDB":
        fields = dict(
            confidence=abuse,
            isp="Example Network",
            country="US",
            hostnames=[k for k, v in DNS.items() if v == value],
        )
        if abuse:
            fields["lastReportedAt"] = "2026-01-12T07:30:00+00:00"
    else:
        fields = dict(
            pulses=pulses,
            reports=[
                dict(
                    id=f"LAB-{i + 1}",
                    name=f"Synthetic report {i + 1}",
                    created=f"2026-01-1{i}T09:00:00Z",
                )
                for i in range(pulses)
            ],
        )
    return dict(status="Simulated", **fields)


def reference_time():
    return datetime.fromisoformat(STAMP).astimezone(timezone.utc)
