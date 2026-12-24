import csv
import re
import io
import json

import pandas as pd

from .ioc import detect


def batch(raw, limit=50):
    if len(raw) > 65536:
        raise ValueError
    try:
        reader = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        if next(reader, None) != ["ioc"]:
            raise ValueError
        values = {}
        for index, row in enumerate(reader, 1):
            if len(row) != 1 or index > limit:
                raise ValueError
            values[detect(row[0])[1]] = None
        if not values:
            raise ValueError
        return list(values)
    except csv.Error as exc:
        raise ValueError from exc


def safe_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def defang(value):
    if isinstance(value, str):
        return re.sub(r"https?://", lambda m: "hxxps[:]//" if len(m[0]) == 8 else "hxxp[:]//", value, flags=re.I)
    if isinstance(value, dict):
        return {defang(k): defang(v) for k,v in value.items()}
    if isinstance(value, (list, tuple)):
        return [defang(v) for v in value]
    return value


def export(records):
    records = defang(records)
    frame = pd.json_normalize(records).map(safe_cell)
    frame.columns = [safe_cell(c) for c in frame.columns]
    return json.dumps(records, indent=2), frame.to_csv(index=False, quoting=csv.QUOTE_ALL)
