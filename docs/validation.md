# ThreatLens 3.0 validation

## Local checks

Windows, Python 3.13.15, Node.js 24.22.1 and npm 12.2.1.

| Check | Observed result |
| --- | --- |
| Python suite | 100 passed, including the 95 legacy tests |
| Frontend | Clean npm ci, strict TypeScript check and Vite production build passed |
| Windows launcher | start.cmd built and served the console. HTTP 200 at 127.0.0.1:8765. Listener verified on loopback only |
| Microsoft Edge | Nine pages and the empty state exercised at 1440×900 and 1920×1080. All nine also checked for page overflow at 1024 and 390 pixels |
| Graph and hunting | Source filter, entity selection, zoom, fit, template switching and experimental Sigma download passed |
| Bulk and matching | Sorted and paginated records, exported four selected critical records, rejected invalid CSV, analyzed scenario.csv, matched three JSON events, verified two LAB-08 hits |
| Cases and reports | Filtered cases, created a case from an IOC, verified its notes workflow, downloaded a PDF with a valid signature, checked the JSON case title and loaded the preview |
| Simulation | Loaded 18 indicators, three cases and synthetic exposure. An independent 8.8.8.8 search returned Unknown |
| PDF preservation | threatlens/document.py unchanged from v2 commit b2a66d3. No byte-for-byte PDF comparison claimed because generation includes timestamps |

Tests cover origin and session checks, a missing live confirmation, upload bounds, malformed data, cache expiry, clock-dependent backoff, score thresholds, safe queries, local matching, case isolation and report generation. Real provider calls require authorized credentials and were not performed. SIEM queries and Sigma conversions have not been exercised in a production environment.

## Reproduce

Use the [local setup](../README.md) then stop any running console before the browser test. In the activated Python environment:

```sh
npm --prefix frontend ci
npm --prefix frontend run build
python -m pytest -q
python -m pip install playwright
python tests/browser_v3.py
```

The browser check uses an installed Microsoft Edge, starts a temporary local API, explicitly loads the synthetic demo and closes the server afterwards. Two deliberate invalid-input requests should return 422. Screenshots default to .venv/screens. Add --capture only to refresh [the tracked screenshots](v3). The [GitHub workflow](../.github/workflows/tests.yml) builds the frontend and runs Python tests. Edge verification is separate.

## Security and tooling notes

- Bandit passed for app.py and threatlens/. npm audit reported zero known vulnerabilities. Python dependency compatibility passed for 51 installed packages.
- pip-audit flagged [CVE-2026-137940](https://advisories.gitlab.io/pypi/pillow/CVE-2026-137940/) in Pillow 13.0.0. The scan listed no fixed version. The application does not accept images for ImageMath processing. Recheck before upgrading.
- The local test client emits a Starlette deprecation warning about httpx. Vite reports a bundle size advisory. The graph and PDF renderer load on demand.
- This is a single-analyst local workbench. See [security and retention](../SECURITY.md).
