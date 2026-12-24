# ThreatLens 2.0 implementation plan

The v1 baseline has seven validated types, fixed-host clients with backoff, deterministic simulation, scoped caches, in-memory SQLite history and export guards. Retain those boundaries and offline regression tests.

1. Replace the single search landing page with a session overview and compact investigation console. Preserve bulk and history.
2. Expand the scalar provider adapter into bounded structured evidence. Add passive type-specific analysis.
3. Separate risk from confidence and explain evidence age, weighting, duplicates and disagreements.
4. Add a local-only log parser and exact correlation against reviewed indicators. Never route log content through lookup.
5. Use correlated evidence for guidance, defensive searches and constrained Sigma exports.
6. Build a provenance graph and observation timeline from stored facts.
7. Extend session SQLite for cases. Build PDF reports from the same evidence snapshot as JSON and CSV.
8. Evaluate optional sources against access and redistribution constraints. Document, capture the local UI and verify CI.

Each milestone runs the offline suite before a push. No hosting or real investigation data.
