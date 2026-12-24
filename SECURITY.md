# Security and privacy

Run ThreatLens on a trusted computer. The Windows launcher binds FastAPI to 127.0.0.1:8765. The optional legacy Streamlit configuration also uses loopback. Keep that binding. Anyone who can access the running tool can consume configured API quotas. Session isolation does not provide user authentication or protection from other processes on your machine.

## Data handling

- Demo results are simulated and require no provider requests. CSV files are parsed locally. ThreatLens never visits indicator URLs or forwards uploaded files.
- In live mode, configured providers receive individual supported indicators. VirusTotal URL identifiers are reversible. Exclude secrets, query tokens, private infrastructure and regulated information.
- Each page load gets a random workspace token held in browser memory. Live and simulated data use separate in-memory SQLite databases and response caches. A reload loses access. Sessions expire after two hours of inactivity and are reclaimed on subsequent session creation. Stop the process to release all session data. The legacy fallback has independent Streamlit state.
- Earlier releases stored live records in plaintext at `data/history.db`. This version neither reads nor deletes those files. Review legacy databases and downloaded reports separately under your retention policy.

## Credentials and network requests

Use local process environment variables. Never put keys in source, screenshots, logs or issues. Revoke exposed keys and restart after rotation. Leave local secrets, databases and reports out of Git.

Provider requests use fixed HTTPS provider hosts, disabled redirects and connect/read timeouts of 3/8 seconds. Provider errors use status labels. Cooldowns apply across sessions in one process. Review provider terms and remaining quota before live use.

CSV export quotes fields and prefixes formula-like strings. Treat external text as untrusted and import cells as text. Report suspected issues privately to the maintainer with sanitized reproduction steps.

## Local investigation data

The API retains the uploaded event rows in memory for field mapping until cleared, replaced or the workspace is discarded. Clear local events removes pending rows and active findings. It has no provider client and sends no log rows to external systems. Do not upload organizational events to Bulk Analysis. That separate workflow sends selected indicators to providers when live mode is enabled.

Cases use session-private in-memory SQLite. Attachments retain copies of matched fields, host names, notes and indicator reports even after clearing active findings. Protect exports and close the process after use on a shared machine. URL defanging does not remove embedded tokens. Do not include confidential URLs.

The optional ThreatFox POST performs only a fixed-host hash search. Enable it only for authorized use. Query templates and Sigma detections are local downloads, not submitted to a SIEM. Treat encoded values as confidential and review every template before execution.

## Loopback API

Use exactly http://127.0.0.1:8765. The API checks Host, browser origin, fetch metadata and a custom console header. There is no permissive CORS configuration. A content security policy restricts scripts and network access. No API key is required by the React client. Only presence labels are exposed. Requests from another local program can emulate the browser, so use a trusted machine.

Live lookups require an enabled server flag, Live mode and explicit confirmation. The local event upload and matching routes are independent of provider lookup. Search inputs and private exports are visible in the current browser. Do not share a running console or reuse a shared browser profile.
