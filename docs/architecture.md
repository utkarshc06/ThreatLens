# Architecture

## Local console

React and TypeScript in frontend/src provide an icon sidebar, global search and mode-specific workspaces. Vite builds frontend/dist, served directly by FastAPI on 127.0.0.1:8765. The application needs no running Vite development server. Use one Uvicorn worker. app.py remains the separate legacy fallback.

- main.tsx coordinates local state. Overview.tsx derives metrics from the latest 200 records, deduplicating risk and type counts by indicator. The activity chart groups active UTC hours. The loaded fixture includes historical training timestamps.
- Investigation.tsx shows source fields, scoring and defensive templates. Graph.tsx uses Cytoscape.js to present direct links, incoming links and related records from the same workspace. Clicking never initiates provider requests. Source labels refer to the underlying evidence. Missing timestamps remain undated.
- Tables.tsx keeps batch lookups separate from log mapping. Cases.tsx and Reports.tsx use snapshots saved by the Python case engine. Preview.tsx loads PDF.js and renders the original PDF bytes locally.
- threatlens/api.py enforces origin and size limits and resolves server-side workspace tokens. A session supports independent live and simulation databases. The service retains up to 48 sessions, two hours idle lifetime, 100 cases per mode, ten attached snapshots per case. Reloading the page starts a new workspace. No session token goes in a URL or local storage.
- demo.py uses an explicit allowlist of reserved training fixtures and a fixed scenario assessment clock. Unlisted indicators have no simulated provider records. Structural URL facts can still be available. Live mode uses the current clock.

## Service routes

All paths below start with /api. The caller sends X-ThreatLens: console, a workspace X-Session token after initialization and X-Mode set to Simulated or Live. Live access requires server opt-in.

| Route | Responsibility |
| --- | --- |
| POST /session, GET /state | Start a private workspace and read its dashboard |
| POST /scenario | Explicitly load the offline exercise once |
| POST /detect, POST /investigate, GET /records/{id} | Validate, review and inspect a stored indicator |
| POST /batch | Validate a raw CSV before client-controlled, paced lookups |
| POST /events, /match, /clear | Parse local events, map fields, correlate or clear data |
| POST /cases, /export | Persist session snapshots or render reports from server-held records |

## Risk model

| Evidence | Points |
| --- | --- |
| VirusTotal | 15 per malicious vote and 5 per suspicious vote, capped at 80 |
| AbuseIPDB | Abuse confidence from 0 to 100 |
| OTX | 5 per pulse up to 30 |

Each provider aggregate enters once. Individual vendors, reports and repeated investigations do not add points. Known repeated OTX IDs are removed from its count. VT uses the last analysis date and AbuseIPDB the last report date. Apply 1 through 30 days, 0.75 through 90 and 0.5 afterwards, rounded to nearest even. Unknown or future dates retain raw points without freshness credit. Pulse creation is not an IOC observation.

Take the maximum plus 10 per additional positive source, capped at 100. Low 0-29, Medium 30-59, High 60-84, Critical 85-100. Without usable votes, explicit abuse confidence or positive mentions the verdict is Unknown. Low does not establish safety.

Coverage counts scored sources over supported sources. VT engine votes and community abuse confidence are direct signals. OTX is weaker context. Confidence starts Low with evidence, Unknown without. One fresh direct observation or both direct sources earns Moderate, both fresh earns High. A direct zero against 30 or more limits it to Low. Sources can overlap. These are triage heuristics, not calibrated probabilities.

## Provider lifecycle

Each dashboard session caches up to 512 successful lookups for 15 minutes. Timestamps describe the investigation, including any cached evidence. The minimum request interval is 15 seconds for VirusTotal and one second for other sources. HTTP 429 and HTTP 503 with Retry-After trigger a process-wide provider cooldown of at least 60 seconds. Delay-seconds and HTTP dates are supported. Missing or invalid delays on 429 fall back to 60 seconds. Overlapping responses preserve the longest deadline. The displayed delay is measured when the report was created. Requests during cooldown return a status without retry. Batch processing pauses between rows. There is no distributed quota tracking or daily budget enforcement.

## Investigation workflow

- evidence.py extracts local structure and bounded provider fields. assessment.py scores only the eligible base providers. threatfox.py supplies optional unscored associations.
- exposure.py consumes local records and reviewed values. Its result stores evidence rows and counts, without the complete organizational log. The API holds pending event rows for mapping until cleared or replaced.
- hunting.py produces guidance and typed templates. relations.py derives sourced edges and dated observations without outbound lookups.
- history.py stores report JSON in cases(id, report) and case snapshots in investigations(id, mode, data). React workspaces use one private connection per mode. The fallback uses separate session stores. Cases use UUIDs, UTC timestamps, normalized record references, analyst text and matched event snapshots. No migration or automatic opening of earlier disk databases occurs.
- cases.py validates updates and isolates modes. document.py renders the saved evidence into static PDF pages and structured exports. Reports never fetch resources.
