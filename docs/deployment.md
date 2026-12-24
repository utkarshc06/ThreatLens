# Deployment

## Local or private

Follow the README with Python 3.13. Keep the loopback binding for local work. For remote private use, restrict access through an authenticated TLS reverse proxy with WebSocket support and a single trusted user. Run one process and persist a writable data directory.

Inject these environment variables through your service secret manager before startup. The application reads process variables directly and does not load .env files.

| Variable | Purpose |
| --- | --- |
| THREATLENS_LIVE | Set to 1 only on a private server to enable the opt-in sidebar toggle |
| VT_API_KEY | VirusTotal v3 |
| ABUSEIPDB_API_KEY | AbuseIPDB v2 |
| OTX_API_KEY | AlienVault OTX v1 |

Restart and review Settings for presence indicators. Missing providers are skipped. Enable Live intelligence explicitly. Check applicable provider terms and quotas before use.

## Public simulation

Deploy the repository root with Python 3.13, install requirements.txt and use app.py as the Streamlit entrypoint. Leave all API keys and THREATLENS_LIVE unset. For a container use the following command behind your hosting platform's HTTPS endpoint.

```sh
python -m streamlit run app.py --server.address 0.0.0.0 --server.port 8501
```

Keep .streamlit/config.toml in the working directory. Verify the offline banner, absence of the live toggle and session isolation before sharing. No external database is required.

### Render Blueprint

[render.yaml](../render.yaml) describes a simulation-only web service. The start command clears the three provider variables and forces THREATLENS_LIVE=0. Keep secrets and Streamlit secrets files off this service. Connect the GitHub repository in Render and select the main branch when creating a Blueprint. Verify the assigned URL against the [acceptance checklist](validation.md) before advertising it.

See the [Render Blueprint reference](https://render.com/docs/blueprint-spec) and [Python version configuration](https://render.com/docs/python-version).
