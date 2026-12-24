# Validation checklist

## Local validation for v1.0.0 (44 tests, mocked providers)

- [x] Run python -m pytest -q with Python 3.13.
- [x] Check valid and invalid inputs, mixed provider failures, cache hits, scoring, database isolation and exports.
- [x] Verify Git excludes .env, .streamlit/secrets.toml, data/history.db and reports/private.csv.
- [x] Start Streamlit and check /_stcore/health on the local port.

## Manual acceptance

- [ ] Confirm simulated labels on the page and in both exports.
- [ ] Upload samples/indicators.csv and inspect eight rows. Confirm samples/invalid.csv is rejected.
- [ ] Check that a second session has empty demo history.
- [ ] On a private instance only, use authorized credentials and a permitted public indicator to verify each provider, then restart and verify SQLite history.
- [ ] Verify hosting access controls, quotas and data retention before production use.
