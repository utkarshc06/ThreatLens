# Security and privacy

Run ThreatLens on a trusted computer. The checked-in Streamlit configuration binds to 127.0.0.1. Keep that binding. Anyone who can access the running tool can consume configured API quotas. Session isolation does not provide user authentication or protection from other processes on your machine.

## Data handling

- Demo results are simulated and require no provider requests. CSV files are parsed locally. ThreatLens never visits indicator URLs or forwards uploaded files.
- In live mode, configured providers receive individual supported indicators. VirusTotal URL identifiers are reversible. Exclude secrets, query tokens, private infrastructure and regulated information.
- Each Streamlit session has separate live results, cached responses and an in-memory SQLite database. A fresh session cannot reopen previous history. Refreshing or closing a tab can end access. Streamlit may retain disconnected sessions temporarily in process memory.
- Earlier releases stored live records in plaintext at `data/history.db`. This version neither reads nor deletes those files. Review legacy databases and downloaded reports separately under your retention policy.

## Credentials and network requests

Use local process environment variables. Never put keys in source, screenshots, logs or issues. Revoke exposed keys and restart after rotation. Leave local secrets, databases and reports out of Git.

Requests use fixed HTTPS provider hosts, disabled redirects and connect/read timeouts of 3/8 seconds. Provider errors use status labels. Cooldowns apply across sessions in one process. Review provider terms and remaining quota before live use.

CSV export quotes fields and prefixes formula-like strings. Treat external text as untrusted and import cells as text. Report suspected issues privately to the maintainer with sanitized reproduction steps.
