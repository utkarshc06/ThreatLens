# ThreatLens 3.0

**Local threat intelligence and SOC investigation console**

[![Validation](https://github.com/utkarshc06/ThreatLens/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/utkarshc06/ThreatLens/actions/workflows/tests.yml)
[Analyst guide](docs/guide.md) · [Architecture and scoring](docs/architecture.md) · [Security](SECURITY.md) · [Validation](docs/validation.md)

Investigate IPs, domains, URLs and file hashes. Trace sourced relationships, match indicators against local events, and document your decision in a case. ThreatLens serves React and its FastAPI endpoints from one loopback address.

![ThreatLens overview showing the explicitly loaded synthetic scenario](docs/v3/overview-1440.png)

**Offline by default.** Screenshots show reserved training indicators and synthetic events. An unlisted indicator returns Unknown in demo mode. No keys are needed to try the workflow.

## Run on Windows

Install Python 3.13 with the Windows Python launcher, Node.js 24 with npm and Git. From PowerShell:

```powershell
git clone https://github.com/utkarshc06/ThreatLens.git
cd ThreatLens
.\start.cmd
```

The launcher prepares a Python environment if needed, installs missing frontend dependencies, builds React and runs FastAPI. Open [127.0.0.1:8765](http://127.0.0.1:8765) in your browser. Keep the terminal open. Stop with Ctrl+C. Use the same script on later runs. Initial dependency installation needs network access. If upgrading an existing environment, refresh both sets of dependencies with the manual commands.

## Manual setup

From the repository root, use a Python 3.13 virtual environment. On Windows activate it with `.venv\Scripts\Activate.ps1` instead of the Bash activation command below.

```sh
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
python -m uvicorn threatlens.api:app --host 127.0.0.1 --port 8765 --no-access-log
```

After setup, only the final command is needed unless frontend files change. The API enforces the exact loopback host and port. Use a single worker. The temporary v2 fallback remains available via `python -m streamlit run app.py --server.address 127.0.0.1` with a separate session.

## Walk through a case

1. Choose **Load demo scenario** on Overview. It loads 18 investigations, three local matches on two lab assets and three cases. Charts summarize the current session. The risk and type charts use the latest assessment of each unique IOC.
2. Open a result or press **/** to focus search. Try `192.0.2.42`, `login.example.org` and `unknown.test`. Inspect vendor evidence, scoring decisions, timeline and recommendations.
3. Explore **IOC Relationships**. Filter by source, select a node and check its provenance. **Threat Hunting** provides Splunk SPL, KQL and supported Sigma templates. Validate them before use.
4. In **Bulk Analysis**, upload [indicators.csv](samples/indicators.csv). In **Internal Exposure**, upload [security.csv](samples/security.csv), map fields and choose **Match locally**. Logs never enter an enrichment endpoint.
5. Choose **Add to case**, attach evidence, save notes and review the PDF in **Reports**. Export before reloading. History, cases and findings are private to the current in-memory workspace. A reload starts a new one.

![IOC relationships with a source filter and selected entity](docs/v3/graph-1440.png)

<details>
<summary>Investigation, analysis and reporting screenshots</summary>

![IOC investigation](docs/v3/investigation-1440.png)
![Provider evidence and detection engines](docs/v3/evidence-1440.png)
![Bulk analysis](docs/v3/bulk-1440.png)
![Threat hunting](docs/v3/hunting-1440.png)
![Internal exposure](docs/v3/exposure-1440.png)
![Case editor](docs/v3/cases-1440.png)
![Report preview](docs/v3/reports-1440.png)
![Settings](docs/v3/settings-1440.png)

</details>

[All screenshots at 1440×900 and 1920×1080](docs/v3)

## Optional live intelligence

**Verification against live APIs requires authorized provider credentials.** Tests use synthetic responses. Set process environment variables before starting the server. [.env.example](.env.example) lists the names. No .env file is loaded automatically.

| Server variable | Purpose |
| --- | --- |
| `THREATLENS_LIVE=1` | Enable the live switch in Settings |
| `VT_API_KEY` | Existing VirusTotal reports for all seven supported types |
| `ABUSEIPDB_API_KEY` | 90-day IP reports |
| `OTX_API_KEY` | Pulse context for supported IPs, domains and file hashes |
| `THREATLENS_THREATFOX=1` and `THREATFOX_API_KEY` | Optional authorized MD5 and SHA-256 associations |

Settings displays credential presence only. Confirm external disclosure only for approved indicators. URL identifiers are reversible. No suspicious URL visits, sample retrieval or automatic file submissions. Review [provider terms and limits](docs/guide.md).

## Architecture

```mermaid
flowchart LR
  A[React console] --> B[FastAPI on loopback]
  B --> C[Fixture or authorized provider]
  C --> D[Evidence and risk assessment]
  D --> E[Session SQLite]
  B --> F[Local event matching]
  E --> F
  D --> G[Relationships and hunt guidance]
  E --> H[Case snapshots and original PDF renderer]
  F --> H
```

The frontend uses Vite, TypeScript, Tailwind CSS, shadcn/ui, Lucide, Recharts and Cytoscape.js. PDF.js previews the same bytes offered for download. The existing Python assessment, SQLite, provider and ReportLab services remain the source of evidence.

## Validation and limits

Run `python -m pytest -q` and `npm --prefix frontend run build`. See [validation](docs/validation.md) for browser checks, security findings and limitations.

- Single trusted local analyst. No remote authentication or durable case storage.
- Scores are triage heuristics. Unknown means insufficient evidence. A recorded match alone does not establish compromise.
- Intelligence depends on endpoint access. Complete behavior feeds and historical reputation series are unavailable. No automatic containment or speculative ATT&CK mapping.

## License

[MIT License](LICENSE) © 2026 Utkarsh Chavare. The adapted shadcn/ui button retains its [upstream license](frontend/SHADCN-LICENSE).
