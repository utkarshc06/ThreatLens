"""Loopback-only API for the bundled console. One process, no external storage."""

import json
import os
import time
from datetime import timedelta
from pathlib import Path
from threading import Lock
from .routes import CaseInput, Mapping, Download
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .cases import build_case, snapshot
from .demo import FIXTURES, reference_time
from .document import dossier, pdf
from .engine import investigate
from .exposure import FIELDS, TYPES, canonical, correlate, events, for_ioc
from .history import SessionHistory
from .hunting import guidance, templates
from .ioc import detect
from .providers import KEYS
from .relations import relationships
from .reports import batch, export
from .threatfox import enabled

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
HOST = "127.0.0.1:8765"
ROOT = Path(__file__).resolve().parents[1]
sessions = {}
guard = Lock()


class Workspace:
    def __init__(self, live):
        self.live = live
        self.mode = "Live" if live else "Simulated"
        self.db = SessionHistory()
        self.cache = {}
        self.findings = None
        self.loaded = False
        self.events = []
        self.lock = Lock()

    def record(self, value):
        return dict(
            investigate(value, live=self.live, cache=self.cache), id=uuid4().hex
        )

    def rows(self, ids):
        index = {r["id"]: r for r in self.db.recent()}
        if any(i not in index for i in ids):
            raise HTTPException(404, "Record unavailable in this session.")
        return [index[i] for i in dict.fromkeys(ids)]

    def cases(self):
        return self.db.cases(self.mode)

    def case(self, cid):
        for c in self.cases():
            if c["id"] == cid:
                return c
        raise HTTPException(404, "Case unavailable.")

    def match(self, data, mapping):
        values = [r["ioc"] for r in self.db.recent()]
        if not values:
            raise ValueError
        self.findings = correlate(data, values, mapping)
        self.findings.update(reviewed=list(set(map(canonical, values))), mode=self.mode)

    def scenario(self):
        if self.live or self.loaded or self.findings is not None:
            raise HTTPException(
                409, "Use a simulated session without existing findings."
            )
        values = list(FIXTURES) + ["unknown.test"]
        order = [2, 1, 4, 5, 9, 8, 3, 7, 13, 14, 11, 12, 16, 17, 6, 0, 15, 10]
        records = []
        for hour, count in enumerate([1, 2, 1, 4, 2, 3, 5]):
            for n in range(count):
                r = self.record(values[order[len(records)]])
                r["timestamp"] = (
                    reference_time() + timedelta(hours=hour + 1, minutes=n * 8)
                ).isoformat()
                records.append(r)
        self.db.save(records)
        self.match(
            events((ROOT / "samples/security.json").read_bytes()),
            {k: k for k in FIELDS},
        )
        for title, indices, state, notes in [
            (
                "Credential lure on LAB-08",
                [-1, -3, -4],
                "Investigating",
                "Review the proxy action and sign-in telemetry.",
            ),
            (
                "Unverified executable on LAB-09",
                [-2],
                "Escalated",
                "Confirm signer and check process creation.",
            ),
            (
                "Relay domain review",
                [7],
                "Open",
                "Verify ownership before containment.",
            ),
        ]:
            case = build_case(
                title,
                snapshot([records[i] for i in indices], self.findings),
                state,
                notes,
                "",
            )
            self.db.save_case(case)
        self.loaded = True


def error(code, message):
    return JSONResponse({"detail": message}, status_code=code)


@app.middleware("http")
async def local(request: Request, call_next):
    headers = request.headers
    if (
        headers.get("host") != HOST
        or headers.get("origin", "http://" + HOST) != "http://" + HOST
    ):
        return error(403, "Loopback origin required.")
    if request.url.path.startswith("/api"):
        if (
            headers.get("x-threatlens") != "console"
            or headers.get("sec-fetch-site", "same-origin") != "same-origin"
        ):
            return error(403, "Open the local console.")
        size = headers.get("content-length", "0")
        if (
            not size.isdecimal()
            or len(size) > 8
            or int(size) > 1100000
            or "transfer-encoding" in headers
        ):
            return error(413, "Request too large.")
        if request.method == "POST" and "content-length" not in headers:
            return error(411, "Content length required.")
    response = await call_next(request)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
            "frame-src 'self' blob:; frame-ancestors 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
        }
    )
    return response


@app.exception_handler(ValueError)
@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return error(
        422, "Invalid input. Check the indicator, assigned fields and size limits."
    )


@app.post("/api/session")
def session():
    with guard:
        now = time.monotonic()
        for token in list(sessions):
            if now - sessions[token][0] > 7200:
                sessions.pop(token)
        if len(sessions) >= 48:
            raise HTTPException(429, "Too many local sessions. Restart the console.")
        token = uuid4().hex
        sessions[token] = [now, {}]
        return {"token": token}


def workspace(request):
    token = request.headers.get("x-session")
    mode = request.headers.get("x-mode")
    if mode not in ("Simulated", "Live") or (
        mode == "Live" and os.getenv("THREATLENS_LIVE") != "1"
    ):
        raise HTTPException(403, "Mode unavailable.")
    with guard:
        entry = sessions.get(token)
        now = time.monotonic()
        if not entry or now - entry[0] > 7200:
            raise HTTPException(401, "Session expired. Reload for a new session.")
        entry[0] = now
        if mode not in entry[1]:
            entry[1][mode] = Workspace(mode == "Live")
        return entry[1][mode]


def summary(ws):
    keys = (
        "id",
        "ioc",
        "kind",
        "severity",
        "score",
        "confidence",
        "timestamp",
        "coverage",
    )
    return dict(
        mode=ws.mode,
        loaded=ws.loaded,
        liveAllowed=os.getenv("THREATLENS_LIVE") == "1",
        providers={
            n: (
                "Disabled"
                if n == "ThreatFox" and not enabled()
                else "Configured"
                if os.getenv(k)
                else "No key"
            )
            for n, k in KEYS.items()
        },
        rows=[{key: r[key] for key in keys} for r in ws.db.recent()],
        cases=[
            {k: v for k, v in c.items() if k != "evidence"}
            | {"refs": [i["record"]["id"] for i in c["evidence"]]}
            for c in reversed(ws.cases())
        ],
        exposure={k: v for k, v in ws.findings.items() if k != "reviewed"}
        if ws.findings
        else None,
    )


@app.get("/api/state")
def state(request: Request):
    return summary(workspace(request))


@app.post("/api/scenario")
def scenario(request: Request):
    ws = workspace(request)
    with ws.lock:
        ws.scenario()
        return summary(ws)


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Indicator(Payload):
    value: str = Field(min_length=1, max_length=2048)
    confirm: bool = False


@app.post("/api/detect")
def identify(request: Request, body: Indicator):
    workspace(request)
    return {"kind": detect(body.value)[0]}


@app.post("/api/investigate")
def lookup(request: Request, body: Indicator):
    ws = workspace(request)
    if ws.live and not body.confirm:
        raise HTTPException(403, "Confirm provider disclosure.")
    record = ws.record(body.value)
    ws.db.save([record])
    return {"id": record["id"]}


@app.get("/api/records/{rid}")
def detail(request: Request, rid: str):
    ws = workspace(request)
    r = ws.rows([rid])[0]
    exposure = for_ioc(ws.findings, r["ioc"])
    relations = relationships(r)
    neighbors = list(relations["edges"])
    roots = {e["target"] for e in neighbors} | {r["ioc"]}
    seen = {r["ioc"]}
    for other in ws.db.recent():
        if other["ioc"] in seen:
            continue
        seen.add(other["ioc"])
        for edge in relationships(other)["edges"]:
            if edge["origin"] in roots or edge["target"] == r["ioc"]:
                neighbors.append(dict(**edge, originKind=other["kind"]))
    return dict(
        **r,
        **relations,
        neighbors=neighbors,
        exposure=exposure,
        guidance=guidance(r, exposure),
        templates=templates(r["ioc"]),
    )


@app.post("/api/batch")
async def parse_batch(request: Request):
    ws = workspace(request)
    return batch(await request.body(), 5 if ws.live else 50)


@app.post("/api/events")
async def parse_logs(request: Request):
    ws = workspace(request)
    data = events(await request.body())
    ws.events = data
    ws.findings = None
    return {
        "total": len(data),
        "columns": sorted(set().union(*(r.keys() for r in data))),
    }


@app.post("/api/match")
def match(request: Request, body: Mapping):
    ws = workspace(request)
    m = body.mapping
    columns = set().union(*(r.keys() for r in ws.events))
    if (
        not set(m).intersection(TYPES)
        or not set(m).issubset(FIELDS)
        or not set(m.values()) <= columns
    ):
        raise ValueError
    ws.match(ws.events, m)
    return {"matched": ws.findings["matched"]}


@app.post("/api/clear")
def clear(request: Request):
    ws = workspace(request)
    ws.events = []
    ws.findings = None
    return {"cleared": True}


@app.post("/api/cases")
def save_case(request: Request, body: CaseInput):
    ws = workspace(request)
    with ws.lock:
        old = ws.case(body.id) if body.id else None
        if not old and len(ws.cases()) >= 100:
            raise HTTPException(409, "Session limit of 100 cases reached.")
        items = list(old["evidence"]) if old else []
        for item in snapshot(ws.rows(body.ids), ws.findings):
            if item not in items:
                items.append(item)
        try:
            c = build_case(
                body.title, items, body.status, body.notes, body.disposition, old
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        ws.db.save_case(c)
        return {"id": c["id"]}


@app.post("/api/export")
def download(request: Request, body: Download):
    ws = workspace(request)
    fmt = body.format
    case = None
    if body.target in ("hits", "findings"):
        if not ws.findings or fmt == "pdf":
            raise ValueError
        records = (
            [ws.findings]
            if body.target == "findings"
            else [dict(mode=ws.mode, **m) for m in ws.findings["matches"]]
        )
    else:
        if body.target == "case":
            case = ws.case(body.case_id)
            items = case["evidence"]
        else:
            if not body.ids or (len(body.ids) > 10 and (body.full or fmt == "pdf")):
                raise ValueError
            items = snapshot(
                ws.rows(body.ids), ws.findings if body.full or fmt == "pdf" else None
            )
        if fmt == "pdf":
            return Response(pdf(dossier(items, case)), media_type="application/pdf")
        if fmt == "json" and (body.full or case):
            return JSONResponse(dossier(items, case))
        records = [i["record"] for i in items]
    js, csv = export(records)
    return Response(
        js if fmt == "json" else csv,
        media_type="application/json" if fmt == "json" else "text/csv",
    )


dist = ROOT / "frontend/dist"
if dist.is_dir():
    app.mount("/", StaticFiles(directory=dist, html=True))
