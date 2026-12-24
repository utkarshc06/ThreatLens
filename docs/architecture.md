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

Use the largest contribution plus 10 for each additional positive source, capped at 100. For example, five malicious votes and confidence 65 give 75 + 10 = 85. Low spans 0-29, Medium 30-59, High 60-84 and Critical 85-100.

Harmless votes or explicit zero abuse confidence can establish a zero score. Undetected votes alone, zero pulses, unavailable providers and missing records supply no score. With no scored sources the result is Unknown. Signals may overlap. Pulse mentions are contextual and the heuristic is not a calibrated probability. Inspect conflicting evidence manually.

## Provider lifecycle

Each dashboard session caches up to 512 successful lookups for 15 minutes. Timestamps describe the investigation, including any cached evidence. The minimum request interval is 15 seconds for VirusTotal and one second for other sources. HTTP 429 and HTTP 503 with Retry-After trigger a process-wide provider cooldown of at least 60 seconds. Delay-seconds and HTTP dates are supported. Missing or invalid delays on 429 fall back to 60 seconds. Overlapping responses preserve the longest deadline. The displayed delay is measured when the report was created. Requests during cooldown return a status without retry. Batch processing pauses between rows. There is no distributed quota tracking or daily budget enforcement.
