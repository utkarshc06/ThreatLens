# Architecture

Streamlit orchestrates the following modules in threatlens.

1. ioc.py validates printable ASCII input up to 2,048 characters. IPs are canonicalized and hashes and domains lowercased. URL paths and queries are preserved. No DNS resolution occurs.
2. reports.py validates the entire batch before dispatch. Pandas flattens JSON for spreadsheet export.
3. engine.py selects demo.py by default. Simulation derives stable values from the first SHA-256 digest byte. Live mode calls providers.py sequentially. Only selected fields enter the result.
4. history.py uses a separate in-memory SQLite database per session. Each write trims live history to the latest 200 reports. The UI keeps simulated records in Streamlit session state.
5. app.py displays Plotly source bars, evidence, timestamps and download controls.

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
- exposure.py consumes local records and reviewed values. Its result stores evidence rows and counts, without the complete organizational log. workspace.py manages mappings and renders local findings.
- hunting.py produces guidance and typed templates. relations.py derives sourced edges and dated observations without outbound lookups.
- history.py stores report JSON in cases(id, report) and case snapshots in investigations(id, mode, data). Separate in-memory connections serve session history and case work. Cases use UUIDs, UTC timestamps, normalized record references, analyst text and matched event snapshots. No migration or automatic opening of earlier disk databases occurs.
- cases.py validates updates and isolates modes. document.py renders the saved evidence into static PDF pages and structured exports. Reports never fetch resources.
