# ThreatLens 3.0 architecture audit and release gates

1. Retain the validated Python service modules, in-memory SQLite, provider gates, offline suite and document.pdf renderer. Streamlit couples rendering to session state. Keep app.py as a legacy fallback only.
2. Use a same-origin loopback FastAPI service with isolated tab workspaces and request limits. Serve a compiled Vite SPA. Build an accessible persistent shell and dashboard from actual workspace summaries.
3. Replace digest-derived simulation with specific synthetic observations on documentation addresses and example domains. Never assign reputation to an arbitrary value.
4. Wire investigations, Cytoscape evidence, batch actions and defensive templates to the engine. Use separate local log routes with no enrichment.
5. Support session case snapshots, PDF preview and exports. Validate the real local app in Edge at both desktop resolutions, inspect screenshots and check narrow layouts.
6. Publish documentation and verified screenshots. Run Python regression tests, TypeScript production build and GitHub Actions. No hosting.
