"""Ordinal triage heuristics. Provider aggregates are each counted once."""
from datetime import datetime, timezone




def observed(value):
    try:
        if type(value) in (int, float):
            dt = datetime.fromtimestamp(value, timezone.utc)
        else:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else None
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def score(results, kind="IPv4", now=None):
    now = now or datetime.now(timezone.utc)
    eligible = ["VirusTotal"]
    if kind.startswith("IP"):
        eligible.append("AbuseIPDB")
    if kind != "URL":
        eligible.append("OTX")
    points, reasons, dates = {}, [], {}
    fresh = 0
    for name in eligible:
        item = results.get(name, {})
        raw = None
        stamp = None
        if name == "VirusTotal":
            m, s, h = [item.get(k, 0) for k in ("malicious", "suspicious", "harmless")]
            if m+s+h:
                raw = min(80, 15*m + 5*s)
                why = f"{m} malicious x 15 + {s} suspicious x 5, cap 80; {h} harmless"
            stamp = observed(item.get("last_analysis_date"))
        elif name == "AbuseIPDB":
            raw = item.get("confidence")
            why = f"90-day abuse confidence {raw} x 1"
            stamp = observed(item.get("lastReportedAt"))
        elif item.get("pulses"):
            ids = [str(p["id"]) for p in item.get("reports", []) if p.get("id")]
            count = max(0, item["pulses"] - len(ids) + len(set(ids)))
            raw = min(30, 5*count)
            why = f"{count} pulse mentions after known duplicates x 5, cap 30 (context only)"
        if raw is None:
            reasons.append(f"{name}: {item.get('status', 'Unavailable')}, no scoring evidence")
            continue
        age = (now - stamp).days if stamp else None
        if age is not None and age >= 0:
            dates[name] = f"{age} days old"
            fresh += int(age <= 30)
        else:
            dates[name] = "Unknown age"
        weight = 0.5 if age is not None and age > 90 else 0.75 if age is not None and age > 30 else 1
        points[name] = round(raw*weight)
        reasons.append(f"{name}: {why}. {dates[name]}, weight {weight} = {points[name]} points")
    direct = [v for k, v in points.items() if k != "OTX"]
    conflict = bool(direct and min(direct) == 0 and max(direct) >= 30)
    bonus = 10 * max(0, sum(v > 0 for v in points.values()) - 1)
    total = min(100, max(points.values()) + bonus) if points else None
    severity = "Unknown" if total is None else next(label for floor, label in
        [(85, "Critical"), (60, "High"), (30, "Medium"), (0, "Low")] if total >= floor)
    confidence = "Unknown" if not points else "Low"
    if direct and not conflict and (fresh or len(direct) > 1):
        confidence = "High" if fresh >= 2 and len(direct) == 2 else "Moderate"
    if results.get("ThreatFox", {}).get("status") == "Context only":
        reasons.append("ThreatFox associations are contextual, excluded from scoring and coverage.")
    if conflict:
        reasons.append("Direct sources disagree. Confidence reduced to Low. Review provider details.")
    if points:
        reasons.append(f"Strongest {max(points.values())} + {bonus} corroboration, capped at 100.")
    return dict(score=total, severity=severity, confidence=confidence, signals=points, bonus=bonus,
                coverage=f"{len(points)}/{len(eligible)}", conflict=conflict, freshness=dates,
                reasons=reasons, reliability={name: {"VirusTotal": "Engine aggregate",
                    "AbuseIPDB": "Community reports", "OTX": "Indirect mentions"}[name]
                    for name in eligible})
