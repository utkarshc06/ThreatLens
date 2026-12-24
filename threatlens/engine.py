from datetime import datetime, timezone

from .ioc import detect
from .evidence import local_facts
from .demo import simulate
from .providers import KEYS, lookup


def score(results):
    points = {}
    votes = results.get("VirusTotal", {})
    if "malicious" in votes and (votes["malicious"] or votes["suspicious"] or votes["harmless"]):
        points["VirusTotal"] = min(80, 15 * votes["malicious"] + 5 * votes["suspicious"])
    abuse = results.get("AbuseIPDB", {}).get("confidence")
    if abuse is not None:
        points["AbuseIPDB"] = abuse
    pulses = results.get("OTX", {}).get("pulses")
    if pulses:
        points["OTX"] = min(30, 5 * pulses)
    if not points:
        return dict(score=None, severity="Unknown", signals={}, bonus=0)
    bonus = 10 * max(0, sum(n > 0 for n in points.values()) - 1)
    total = min(100, max(points.values()) + bonus)
    severity = next(label for floor, label in [(85, "Critical"), (60, "High"),
                    (30, "Medium"), (0, "Low")] if total >= floor)
    return dict(score=total, severity=severity, signals=points, bonus=bonus)


def investigate(raw, *, live=False, cache=None):
    mode = "Live" if live else "Simulated"
    kind, value = detect(raw)
    results = {
        name: lookup(name, kind, value, cache=cache) if live else simulate(name, kind, value)
        for name in KEYS
    }
    return dict(ioc=value, kind=kind, mode=mode, providers=results, local=local_facts(kind, value),
                timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                **score(results))
