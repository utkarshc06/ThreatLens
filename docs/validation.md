# Release validation

The v1.0.0 application was reviewed locally on Windows with Python 3.13.15. The expanded offline suite at 9c2768d passed **55 tests in 2.92 seconds** using `python -m pytest -q`. The original release had 44 tests. [GitHub Actions](https://github.com/utkarshc06/ThreatLens/actions/workflows/tests.yml) tracks subsequent runs.

## Local browser checks

Microsoft Edge ran the dashboard at 127.0.0.1 with the live flag and API keys unset. The offline banner appeared, the live switch was absent and the simulated IPv4 example scored 52 (Medium). A second browser context opened with empty history.

The [sample upload](../samples/indicators.csv) produced eight records in the downloaded JSON. Every record carried the Simulated label. These values exercise the UI and do not describe real reputation.

| Type | Simulated severity |
| --- | --- |
| IPv4 | Medium |
| IPv6 | Critical |
| Domain | Medium |
| URL | High |
| MD5 | High |
| SHA-1 | Medium |
| SHA-256 | Critical |
| Domain (unknown.test) | Unknown |

[Investigation screenshot](images/investigation.png) and [bulk screenshot](images/bulk.png) were captured locally. The original release also passed the local Streamlit health check and Git exclusion checks for .env, Streamlit secrets, SQLite and private reports.

## Automated checks

- Both export formats preserve the simulation label. The malformed sample is rejected. A network mock fails the demo test on any provider request.
- Thresholds at 30, 60 and 85, corroboration, the 100-point cap and missing intelligence passed.
- Mocked provider checks cover missing keys, redirects, timeouts, malformed data, 403, 404 and 429 responses. With a controlled clock the cache hit at 899 seconds, expired at 900 and a 120-second cooldown allowed the next request at 1020.
- Streamlit tests cover navigation, private mode with mocked providers, SQLite persistence and separation of simulated and live history.

## Review findings

Application behavior is unchanged. Track these limitations before wider use.

- Live mode has no user authentication. SQLite history and provider quotas are shared, and query strings can contain sensitive information. Keep live mode private.
- Retry-After accepts numeric seconds only. HTTP dates fall back to 60 seconds, which may be too short. Limits apply per process.
- Batch and single-result download controls share labels and filenames. Check the report scope before saving. The zero-point bar has no visible value in the captured chart. ASN and ISP labels use title case.
- Validation checks URL hosts and percent escapes but does not enforce every path character rule. A syntactically accepted URL can still be rejected by a provider.

## Outstanding checks

- [ ] Verify authorized provider responses and live history across a server restart on a private instance. No local provider credentials were available.
- [ ] Authenticate hosting, deploy and confirm public health, navigation, session isolation, exports, simulated labels and absence of live controls. No public URL has been verified.
- [ ] Review hosting access controls, quotas and data retention before production use.
