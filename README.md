# ThreatLens &mdash; IOC Intelligence & Threat Analysis Platform

A lightweight Streamlit workbench for SOC investigations. Offline simulation is the default.
See [the implementation plan](PLAN.md).

Supports IPv4, IPv6, ASCII domains, HTTP(S) URLs, MD5, SHA-1 and SHA-256.

Passive adapters use fixed provider hosts, timeouts, 15-minute caching and per-process cooldowns.

Risk uses the strongest signal plus 10 per additional positive source, capped at 100. Missing evidence stays Unknown.

Run `streamlit run app.py` and try `192.0.2.42` or `unknown.test`.

Upload [sample indicators](samples/indicators.csv) for batch analysis. Export individual records or the full batch.

Demo history stays in session memory. Private live history uses SQLite. Run `python -m pytest -q` for offline checks.
