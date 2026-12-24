import json
import sqlite3
from threading import Lock


class SessionHistory:
    """One private in-memory database per Streamlit session."""

    def __init__(self):
        # Streamlit may run successive requests on different threads.
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._lock = Lock()
        self._db.execute("CREATE TABLE cases (id INTEGER PRIMARY KEY, report TEXT)")

        self._db.execute("CREATE TABLE investigations (id TEXT PRIMARY KEY, mode TEXT, data TEXT)")

    def save_case(self, case):
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO investigations VALUES (?, ?, ?)",
                             (case["id"], case["mode"], json.dumps(case)))

    def cases(self, mode):
        with self._lock:
            rows = self._db.execute("SELECT data FROM investigations WHERE mode=? ORDER BY rowid",
                                    (mode,))
            return [json.loads(row[0]) for row in rows]

    def save(self, reports):
        with self._lock, self._db:
            self._db.executemany("INSERT INTO cases(report) VALUES (?)",
                                 [(json.dumps(r),) for r in reports])
            self._db.execute("DELETE FROM cases WHERE id <= (SELECT MAX(id) - 200 FROM cases)")

    def recent(self):
        with self._lock:
            rows = self._db.execute("SELECT report FROM cases ORDER BY id DESC")
            return [json.loads(row[0]) for row in rows]
