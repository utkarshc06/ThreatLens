# ThreatLens

**IOC intelligence and threat analysis for SOC investigations**

[![Offline tests](https://github.com/utkarshc06/ThreatLens/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/utkarshc06/ThreatLens/actions/workflows/tests.yml)
[Architecture](docs/architecture.md) &middot; [Local setup](#installation-and-demo) &middot; [Security](SECURITY.md) &middot; [Validation](docs/validation.md)

ThreatLens brings passive reputation checks, provider evidence and exportable investigation records into a local Streamlit dashboard. Submit an IP address, domain, URL or file hash to compare signals and see how each source contributes to the risk score.

> **Demo mode is simulated.** The screenshots below show a local session with synthetic intelligence. The demo runs without API keys.

![ThreatLens showing a simulated IPv4 investigation with risk contributions and provider evidence](docs/images/investigation.png)

## Features

- Detect IPv4, IPv6, ASCII domains, HTTP(S) URLs, MD5, SHA-1 and SHA-256.
- Compare detection votes, abuse confidence, pulse mentions and available network ownership data.
- Review provider errors alongside partial results. Missing evidence can produce **Unknown**.
- Analyze a CSV batch and download nested JSON or flattened CSV reports.
- Review up to 200 records per mode in the current session. Live records use a private in-memory SQLite database.

## Installation and demo

Install Git and Python 3.13. Clone the repository and run these commands in a terminal. On systems where Python is named `python3`, use `python3 -m venv .venv` for the last step.

```sh
git clone https://github.com/utkarshc06/ThreatLens.git
cd ThreatLens
python -m venv .venv
```

Activate with `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on macOS and Linux.

```sh
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address 127.0.0.1
```

Open [the local dashboard](http://127.0.0.1:8501). Stop it with **Ctrl+C**. For later runs, open the repository directory, activate the environment and repeat only the Streamlit command. Leave `THREATLENS_LIVE` unset for simulation.

1. Enter `192.0.2.42` under **Investigate**. Expand **How scoring works** and compare the source scores with the evidence cards.
2. Try `unknown.test` to see how the dashboard handles missing evidence.
3. Open **Bulk analysis** and upload [indicators.csv](samples/indicators.csv). Use **Download batch JSON** for the full batch or **Download report CSV** for the selected row. **History** reopens individual investigations.

Use a UTF-8 CSV with one column named `ioc`. The limit is 64 KiB and 50 data rows in demo mode or 5 in live mode. One invalid row rejects the batch. Normalized duplicates run once.

<details>
<summary>Screenshot of simulated bulk analysis</summary>

![Batch results for all seven indicator types with report downloads](docs/images/bulk.png)

</details>

## Provider coverage and API configuration

| Indicator | VirusTotal | AbuseIPDB | AlienVault OTX |
| --- | --- | --- | --- |
| IPv4 and IPv6 | IP report | 90-day check | Pulse count |
| Domain | Domain report | &mdash; | Pulse count |
| HTTP(S) URL | Existing URL report | &mdash; | &mdash; |
| MD5, SHA-1 and SHA-256 | File report | &mdash; | Pulse count |

Provider adapters have been tested with mocked responses. **Live API verification requires provider credentials.** Authenticated live results have not been verified. Country, ASN, owner, ISP and reputation depend on provider coverage.

For live use, set process environment variables locally before startup. The [environment template](.env.example) lists the names. The app does not load a local .env file automatically.

| Environment variable | Purpose |
| --- | --- |
| `VT_API_KEY` | VirusTotal v3 |
| `ABUSEIPDB_API_KEY` | AbuseIPDB v2 |
| `OTX_API_KEY` | AlienVault OTX v1 |
| `THREATLENS_LIVE` | Set to `1` to expose the opt-in **Live intelligence** switch |

Restart the process and check **Settings** for key availability. Providers without credentials are skipped. Enable **Live intelligence** in the sidebar only for indicators you may disclose. Leave the switch off to keep using simulation.

## Architecture

```mermaid
flowchart LR
    UI[Streamlit] --> V[Validate and normalize]
    V --> D[Offline simulation]
    V --> P[Private provider lookups]
    D --> S[Correlate and score]
    P --> S
    S --> R[Dashboard and exports]
    S --> H[Session history or SQLite]
```

The highest provider score sets the baseline. Each additional positive source adds 10 points, up to 100. For example, a baseline of 75 and one corroborating source yield 85, classified as Critical. The score is a triage heuristic. **Low does not establish safety.** See the [signal weights, thresholds and cache policy](docs/architecture.md).

## Security

Keep the tool bound to the loopback address. Uploaded CSV files are parsed locally. Live mode sends individual indicators to configured providers, including reversible URL identifiers. ThreatLens does not visit submitted URLs or submit files for scanning.

History and live lookup caches are isolated by session. Export reports before refreshing or closing the tab. Previous versions may have left a plaintext `data/history.db` file on disk. The current version leaves that file untouched. See [security and privacy boundaries](SECURITY.md).

## Testing

```sh
python -m pytest -q
```

The offline suite exercises validation, provider responses, scoring, history, exports and Streamlit workflows. See [validation results](docs/validation.md), [development plan](PLAN.md) and [contributor guidance](AGENTS.md).

## License

[MIT License](LICENSE) &copy; 2026 Utkarsh Chavare.
