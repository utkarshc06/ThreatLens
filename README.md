# ThreatLens 2.0

**Threat Intelligence & SOC Investigation Platform**

[![Offline tests](https://github.com/utkarshc06/ThreatLens/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/utkarshc06/ThreatLens/actions/workflows/tests.yml)
[Architecture and scoring](docs/architecture.md) &middot; [Analyst guide](docs/guide.md) &middot; [Security](SECURITY.md) &middot; [Validation](docs/validation.md)

ThreatLens is a local Streamlit console for investigating IP addresses, domains, URLs and file hashes. Review passive intelligence, check where an indicator appeared in your logs, then preserve the evidence and your decision in a case report.

**Offline by default.** All screenshots use simulated intelligence and synthetic events. No provider credentials are needed for the walkthrough.

![Session overview with a severity distribution and triage queue](docs/images/overview.png)

## Run locally

Use Git and Python 3.13. Run from the repository root so Streamlit reads its local configuration.

```sh
git clone https://github.com/utkarshc06/ThreatLens.git
cd ThreatLens
python -m venv .venv
```

Activate with `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` in Bash. Use `python3` for environment creation if needed.

```sh
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address 127.0.0.1
```

Open [the local console](http://127.0.0.1:8501). Stop with Ctrl+C. On later runs activate the same environment and repeat the Streamlit command.

## Investigate an alert

1. In **Bulk Analysis**, upload [scenario.csv](samples/scenario.csv) and analyze the three training indicators. **Overview** keeps the latest assessment per indicator. **IOC Investigation** accepts single values, including `unknown.test` for missing evidence.
2. Open **Internal Exposure Analysis** and upload [security.json](samples/security.json). Check the field mapping and choose **Match locally**. Expect three matching events across two hosts. The log file never enters a provider request.
3. Select a record in **IOC Relationships** to inspect sourced links or **Threat Hunting** for response guidance, Splunk SPL, Sentinel KQL and supported experimental Sigma rules.
4. In **Investigation Cases**, attach reviewed indicators and save notes. In **Reports**, select the case and prepare its investigation package. Export before refreshing or closing the tab. Session SQLite databases are in memory.
5. For all seven formats use [indicators.csv](samples/indicators.csv) with [security.csv](samples/security.csv). See [field mappings and exercises](docs/guide.md).

![Local correlation of synthetic security events](docs/images/exposure.png)

<details>
<summary>More screenshots from the local console</summary>

![Single indicator assessment](docs/images/investigation.png)
![Bulk results](docs/images/bulk.png)
![Relationships](docs/images/relationships.png)
![Hunting guidance](docs/images/hunting.png)
![Case management](docs/images/cases.png)
![Reports](docs/images/reports.png)

</details>

## Evidence and interpretation

| Type | Local or provider evidence when available |
| --- | --- |
| IPv4 and IPv6 | Address scope, ASN, network, ISP, country, report dates and category IDs |
| HTTP(S) URL | Host, path, lexical cues, vendor verdicts, existing redirect observations |
| ASCII domain | Registrar, dates, DNS records, certificate summary, related addresses |
| MD5, SHA-1, SHA-256 | File identity, family labels, vendor results, sandbox verdicts and optional hash associations |

Scores are transparent triage heuristics. Confidence, dated evidence, conflicts and source coverage are shown separately. **Unknown** means insufficient scoring evidence. Low risk does not establish safety. An exact match shows a recorded value and does not establish execution or compromise.

## Optional live configuration

**Authenticated verification requires provider credentials.** The automated suite uses fixtures. Set environment variables in the local process before startup. [.env.example](.env.example) is a reference only. The app does not read a local .env file automatically.

| Variable | Purpose |
| --- | --- |
| `THREATLENS_LIVE=1` | Show the opt-in Live intelligence switch |
| `VT_API_KEY` | VirusTotal v3 existing reports |
| `ABUSEIPDB_API_KEY` | AbuseIPDB v2 IP checks, 90-day window |
| `OTX_API_KEY` | AlienVault OTX pulse context |
| `THREATLENS_THREATFOX=1` and `THREATFOX_API_KEY` | Optional authorized ThreatFox MD5 and SHA-256 association searches |

Restart, check **Settings**, then enable the sidebar switch only for approved queries. Review [provider scope and terms](docs/guide.md) first. Submitted indicators can contain confidential information. URL identifiers are reversible. No automatic pivoting, suspicious URL visits, sample downloads or file submissions.

## Architecture

```mermaid
flowchart TD
  A[Validated indicators] --> B[Simulation or authorized passive queries]
  B --> C[Evidence and assessment]
  C --> D[Relationships and timeline]
  C --> E[Reviewed indicators]
  F[Local CSV or JSON events] --> G[Exact matching]
  E --> G
  G --> H[Analyst guidance and cases]
  C --> H
  H --> I[PDF, JSON and CSV]
```

Streamlit manages session state, SQLite holds private snapshots, Pandas handles tables and flattened exports, Plotly visualizes findings, and ReportLab generates PDFs. [Module boundaries and weights](docs/architecture.md) explain how the assessment is constructed.

## Testing and limitations

Run `python -m pytest -q` from the activated environment. See [validation results](docs/validation.md) and [privacy controls](SECURITY.md).

- Local single-analyst use only. No authentication, durable case repository or background monitoring.
- Historical reputation series and complete behavioral feeds are outside the configured endpoints. Provider access and data quality vary.
- Hunt templates require environment-specific validation. No automatic containment or inferred ATT&CK attribution.

## License

[MIT License](LICENSE) &copy; 2026 Utkarsh Chavare.
