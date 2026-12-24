# ThreatLens 2.0 validation

## Local regression

The Windows Python 3.13.15 environment passed **95 tests** using `python -m pytest -q`. The [GitHub Actions workflow](../.github/workflows/tests.yml) runs the offline suite on Linux. All provider fixtures are synthetic. **Authenticated live API verification requires authorized provider credentials and was not performed.**

| Area | Exercised behavior |
| --- | --- |
| Inputs | Seven IOC formats, malformed values, CSV bounds, duplicate JSON keys, flat log requirements |
| Provider safety | Timeouts, redirects disabled, no keys, malformed data, key reflection rejection, unavailable reports, opt-in hash search |
| Cache and throttling | Controlled expiry at 900 seconds, numeric and HTTP-date Retry-After, overlapping 429 and 503 deadlines |
| Assessment | Severity boundaries, cap, duplicate pulse IDs, conflict handling, unknown results, age weighting and confidence |
| Correlation | Exact field matches, canonicalization, UTC conversion, event counts, source-labelled relations and no invented timeline |
| Privacy | Separate session history and cache, mixed-mode case rejection, offline end-to-end case and PDF with outbound requests blocked |
| Output | Defanged URL reports, CSV cell guarding, PDF structure, Sigma selection, encoded SPL and KQL templates |

## Browser verification

Microsoft Edge opened all nine pages against local Streamlit with simulated intelligence. The walkthrough submitted 192.0.2.42, analyzed samples/scenario.csv and mapped samples/security.json. Downloaded findings contained three matching events and three distinct indicators. The automated case workflow verified LAB-08 and LAB-09 as the two host values.

The browser saved a case, downloaded its PDF and JSON, verified the PDF signature and checked the saved title and one matching event for the attached record. See [actual screenshots](images/). SIEM execution, Sigma backend conversion and end-to-end live service behavior remain unverified.

## Security checks

- Bandit passed on app.py and threatlens/ after the HTTP timeout arguments were made explicit. No checks were suppressed.
- Dependency compatibility passed for 42 installed packages. Git excluded .env, .streamlit/secrets.toml, data/history.db and reports/private.csv.
- pip-audit identified one outstanding advisory in the local environment. [CVE-2026-137940](https://advisories.gitlab.io/pypi/pillow/CVE-2026-137940/) affects Pillow 13.0.0 ImageMath operations. The audit listed no fixed version. ThreatLens does not process image uploads or call ImageMath. Recheck on dependency updates.
- This is a local single-analyst tool. Session isolation is not OS-level access control. See [security boundaries](../SECURITY.md).
