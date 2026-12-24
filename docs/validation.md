# Local validation

## Regression suite

On Windows with Python 3.13.15, `python -m pytest -q` passed **65 tests**. All provider responses used for tests were mocked. The [GitHub Actions workflow](../.github/workflows/tests.yml) repeats the offline suite on Linux.

- A mocked three-provider investigation scored 80. A second live session opened with empty history and cache. Switching back to simulation showed no live records. SQLite retained only the latest 200 rows.
- Tests cover risk thresholds, the 100-point cap, corroboration, missing intelligence, redirects, timeouts, invalid data, missing keys and error statuses.
- A controlled clock verified a cache hit at 899 seconds, expiry at 900 and recovery after a 120-second 429 cooldown. Additional cases cover HTTP dates, numeric delays, invalid headers and overlapping deadlines on 429 and 503. A regression test covers floating-point noise in the displayed countdown found by Linux CI.
- Tests verify simulation labels in CSV and JSON, formula-like cell handling, invalid CSV rejection and no provider calls in demo mode.

## Browser checks

Microsoft Edge ran the dashboard locally with live mode disabled. The offline banner appeared and no live switch was available. The [IPv4 investigation](images/investigation.png) scored 52 (Medium). A second browser context opened with empty history.

The [batch screenshot](images/bulk.png) uses [the sample CSV](../samples/indicators.csv). The downloaded batch JSON contained eight simulated rows. The individual report CSV carried the simulation label and had a distinct filename. These severities are synthetic.

| Indicator | Simulated severity |
| --- | --- |
| IPv4 | Medium |
| IPv6 | Critical |
| Domain | Medium |
| URL | High |
| MD5 | High |
| SHA-1 | Medium |
| SHA-256 | Critical |
| Domain (unknown.test) | Unknown |

## Security checks and limitations

- Bandit reported no findings in app.py and threatlens/. Dependency compatibility passed for all 41 installed packages. Git ignored .env, .streamlit/secrets.toml, data/history.db and reports/private.csv.
- pip-audit reported one advisory in the installed dependency set. [CVE-2026-137940](https://advisories.gitlab.io/pypi/pillow/CVE-2026-137940/) affects Pillow 13.0.0 ImageMath operations. No fixed version was listed at audit time. ThreatLens processes CSV and text inputs and does not invoke ImageMath. Recheck when updating dependencies.
- **Live provider verification requires credentials.** No authenticated requests were made. To verify privately, configure the environment variables in the README, opt in to live mode and use an authorized public indicator. Check each provider status and your quota before further queries.
