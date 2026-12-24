# Security and privacy

**Use public deployments only for simulation with synthetic inputs.** Streamlit receives inputs and CSV contents on the application server. The app does not forward CSV files or visit indicator URLs. Live queries disclose individual indicators to the providers listed in README. VirusTotal URL identifiers are reversible. Never submit sensitive paths, query tokens, private infrastructure or regulated information.

Live mode assumes a trusted single analyst. There is no built-in authentication or tenant isolation. Anyone with access to a live instance can use its quota and read shared live history. Restrict access and use an encrypted volume. SQLite stores plaintext in data/history.db and retains records until removed. Stop the service before archiving or removing its database. Protect downloaded reports separately.

Set credentials through the server environment only. Keep real keys out of screenshots, logs, source and tickets. Restart to clear process caches after rotation. Revoke exposed keys immediately. The example file contains blank placeholders. Do not place actual reports or samples under version control.

Outbound GET requests use fixed HTTPS provider hosts, disabled redirects and connect/read timeouts of 3/8 seconds. Provider errors are reduced to status labels. CSV export quotes cells and prefixes formula-like strings. Treat all external text as untrusted and import CSV as text.

Report suspected issues privately to the maintainer with sanitized reproduction steps.
