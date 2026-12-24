# ThreatLens &mdash; IOC Intelligence & Threat Analysis Platform

Investigate an indicator, compare provider evidence and export a triage report from one Streamlit dashboard. **Starts offline with simulated results.** No credentials required.

## Quick start

Use Python 3.13 from the repository root.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m streamlit run app.py --server.address 127.0.0.1
```

Open http://127.0.0.1:8501. On macOS or Linux use `.venv/bin/python` in place of `.venv\Scripts\python`.

1. Analyze `192.0.2.42` to inspect simulated votes, network ownership and source scores. Try `unknown.test` for missing evidence.
2. Upload [indicators.csv](samples/indicators.csv) under **Bulk analysis**. Use UTF-8, a single `ioc` header and at most 64 KiB. The row limit is 50 in demo and 5 in live mode. Invalid rows reject the whole batch. Duplicate normalized values run once.
3. Download nested JSON or flattened CSV. History shows the latest 200 records per mode. Demo uses session memory and private live mode uses SQLite.

## Coverage

| Indicator | VirusTotal | AbuseIPDB | AlienVault OTX |
| --- | --- | --- | --- |
| IPv4, IPv6 | Report | 90-day check | Pulse count |
| ASCII domain | Report | - | Pulse count |
| HTTP(S) URL | Existing report | - | - |
| MD5, SHA-1, SHA-256 | Report | - | Pulse count |

Country, ASN, owner, ISP and reputation appear when available. No scanning or sample submission. **Low does not establish safety.** Unknown indicates insufficient evidence. See [scoring and architecture](docs/architecture.md).

## Operations

- [Deployment and API configuration](docs/deployment.md)
- [Security and privacy boundaries](SECURITY.md)
- [Validation checklist](docs/validation.md)
- [Development plan](PLAN.md) and [contributor guidance](AGENTS.md)

Run `python -m pytest -q` in the activated environment. Tests use local fixtures and mocked providers.

## Resume summary

Built a Python and Streamlit IOC investigation platform integrating three passive intelligence sources, explainable risk scoring, SQLite history, bounded CSV analysis and JSON/CSV reporting. Implemented offline simulation, provider cooldowns and automated regression tests with Pytest.
