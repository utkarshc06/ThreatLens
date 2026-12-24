import json
import sqlite3
from contextlib import closing
from pathlib import Path


def history(scope, records=(), path="data/history.db"):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS cases (id INTEGER PRIMARY KEY, scope TEXT, report TEXT)")
        db.executemany("INSERT INTO cases(scope, report) VALUES (?, ?)",
                       [(scope, json.dumps(r)) for r in records])
        rows = db.execute("SELECT report FROM cases WHERE scope=? ORDER BY id DESC LIMIT 200",
                          (scope,))
        return [json.loads(row[0]) for row in rows]
