from hashlib import sha256


def simulate(name, kind, value):
    if name == "ThreatFox":
        return {"status": "Live opt-in only"}
    seed = sha256(value.encode()).digest()[0]
    if (name == "AbuseIPDB" and not kind.startswith("IP")) or (name == "OTX" and kind == "URL"):
        return {"status": "Unsupported"}
    if value == "unknown.test":
        return {"status": "No record"}
    if name == "VirusTotal":
        fields = dict(malicious=seed % 7, suspicious=seed % 3, harmless=50,
                      undetected=10, reputation=50 - seed)
        if kind.startswith("IP"):
            fields.update(country="US", asn=64500, as_owner="Example Network")
    elif name == "AbuseIPDB":
        fields = dict(confidence=seed % 101, isp="Example Network", country="US")
    else:
        fields = dict(pulses=seed % 8)
    return dict(status="Simulated", **fields)
