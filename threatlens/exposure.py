"""Local-only event matching. No provider client imports."""
import csv
import io
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from .ioc import detect

FIELDS = ("source_ip", "destination_ip", "domain", "url", "file_hash", "hostname", "timestamp")
TYPES = {"source_ip": {"IPv4", "IPv6"}, "destination_ip": {"IPv4", "IPv6"},
         "domain": {"domain"}, "url": {"URL"}, "file_hash": {"MD5", "SHA-1", "SHA-256"}}


def unique_object(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def events(raw):
    if not raw or len(raw) > 1048576:
        raise ValueError
    text = raw.decode("utf-8-sig")
    try:
        if text.lstrip().startswith("["):
            rows = json.loads(text, object_pairs_hook=unique_object)
        else:
            reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
            header = reader.fieldnames or []
            if len(set(header)) != len(header) or not 1 <= len(header) <= 40:
                raise ValueError
            rows = []
            for row in reader:
                if len(rows) >= 5000:
                    raise ValueError
                rows.append(row)
    except (csv.Error, RecursionError) as exc:
        raise ValueError from exc
    if not isinstance(rows, list) or not 1 <= len(rows) <= 5000:
        raise ValueError
    columns = set()
    for row in rows:
        if not isinstance(row, dict) or not row:
            raise ValueError
        for k, v in row.items():
            if not k or not k.isprintable() or len(k) > 80 or isinstance(v, (dict, list)):
                raise ValueError
            columns.add(k)
            if len(columns) > 40 or len(str(v)) > 2048 or not str(v).isprintable():
                raise ValueError
    return rows


def canonical(raw):
    raw = raw.strip()
    if "://" not in raw and raw.endswith(".") and detect(raw[:-1])[0] == "domain":
        raw = raw[:-1]
    kind, value = detect(raw)
    if kind == "URL":
        u = urlsplit(value)
        host = u.hostname.removesuffix(".")
        host = f"[{host}]" if ":" in host else host
        if u.port and u.port != {"http": 80, "https": 443}[u.scheme]:
            host += ":" + str(u.port)
        value = urlunsplit((u.scheme, host, u.path or "/", u.query, u.fragment))
    return kind, value


def timestamp(value):
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return t.astimezone(timezone.utc).isoformat(timespec="microseconds") if t.tzinfo else None
    except (ValueError, OverflowError):
        return None


def correlate(rows, indicators, mapping):
    wanted = {canonical(v) for v in indicators}
    matches = []
    for number, row in enumerate(rows, 1):
        for field, allowed in TYPES.items():
            raw = row.get(mapping.get(field))
            if not isinstance(raw, str) or len(matches) >= 30000:
                continue
            try:
                key = canonical(raw)
            except ValueError:
                continue
            if key in wanted and key[0] in allowed:
                matches.append(dict(event=number, field=field, column=mapping[field],
                                    ioc=key[1], kind=key[0], observed=raw,
                                    host=str(row.get(mapping.get("hostname")) or "")[:255],
                                    time=timestamp(row.get(mapping.get("timestamp")))))
    return summarize(len(rows), matches)


def summarize(total, matches):
    matches = sorted(matches, key=lambda x: x["time"] or "Z")
    times = [x["time"] for x in matches if x["time"]]
    return dict(total=total, matched=len({m["event"] for m in matches}),
                unique=len({m["ioc"] for m in matches}),
                hosts=sorted({m["host"] for m in matches if m["host"]}),
                first=times[0] if times else None, last=times[-1] if times else None, matches=matches)


def for_ioc(result, value):
    key = canonical(value)
    if result and key in result["reviewed"]:
        return summarize(result["total"], [m for m in result["matches"] if (m["kind"], m["ioc"]) == key])
    return None
