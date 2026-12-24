# Analyst guide

## Synthetic exercises

Use Offline demo. Start in a fresh workspace for this exercise. Analyze samples/scenario.csv, then match samples/security.json using the suggested columns. These are training records, not sightings. The file digest is a placeholder.

| Exercise | Observation | Investigation decision |
| --- | --- | --- |
| Suspicious IP | LAB-08 recorded 192.0.2.42 as destination | Check egress policy, action and NAT ownership before proposing an IP block. |
| Phishing triage | LAB-08 recorded hxxps[:]//login.example[.]org/verify | Inspect the host and lexical flags. The synthetic verdict does not resolve whether credentials were entered. Check mail and sign-in telemetry. |
| Malware hash | LAB-09 recorded a synthetic SHA-256 | Look for a matching process event, signer, parent and source path. File presence alone gives no execution evidence. |
| Exposure | Three rows, three unique indicators, two hosts | Preserve matching fields and time bounds in a case. Validate the mappings before escalation. |

For a second scenario use samples/indicators.csv with samples/security.csv. The domain and URL on one row generate two evidence hits but only one matching event. Use unknown.test to exercise unavailable evidence.

## Input contracts

Bulk Analysis expects UTF-8 CSV, one column named `ioc`, up to 64 KiB and 50 rows in simulation or five in live mode. Duplicate normalized indicators are collapsed. The whole batch is validated before dispatch.

Internal Exposure Analysis accepts up to 1 MiB, 5,000 events and 40 distinct columns. Use UTF-8 CSV with unique headers or a JSON array of flat objects. Keep field names under 81 characters and values at most 2,048 printable characters. Choose Skip for unavailable mappings. Use trusted column names. Review the mapped fields before matching.

| Logical field | Interpretation |
| --- | --- |
| source_ip, destination_ip | Exact canonical IPv4 or IPv6, no subnets or ports |
| domain | Lowercase ASCII name, optional final DNS dot. No suffix matches |
| url | HTTP(S), lowercase scheme and host, default ports removed, empty path becomes slash. Preserve path case, percent escapes, query order and fragment |
| file_hash | Lowercase complete MD5, SHA-1 or SHA-256 hex |
| hostname | Host attribution only, supplied by the log. Does not establish compromise |
| timestamp | ISO 8601 with an explicit offset or Z. Convert to UTC. Missing or naive times are excluded from bounds |

Only reviewed indicators from the active mode are compared. Event numbers are one-based data row positions. Invalid individual indicator cells do not match. The original event file is never sent for enrichment. Run Match locally again after changing mappings or investigating new values. Clear local events removes the active result but preserves snapshots already attached to cases.

## Interpretation and hunting

Check the source label, confidence, age and conflict flag before using a score. The graph shows a selected indicator, direct relationships and contextual links from other reviewed records. Select a node or a link in the inspector to navigate. A shared entity, reported redirect, pulse creation or associated IOC observation does not prove an attack sequence. Missing timestamps are not backfilled from lookup time.

SPL assumes index=security. KQL assumes SecurityEvents_CL. Map your normalized fields to the exact logical names above. Apply normalization at ingest, set a time range in the SIEM and validate equality behavior against a known event. Templates encode indicator literals using percent encoding for SPL and Base64 for KQL. Encoding is reversible. No query runs automatically.

Sigma exports are experimental YAML 1.2 in JSON syntax. Map network_connection to SourceIp or DestinationIp, dns_query to QueryName and proxy to cs-uri. Hash records and URLs containing wildcard characters are excluded. Validate conversion and false positives against the target backend before production use. No automatic ATT&CK mapping is performed.

## Cases and reports

Select New case, give it a title, and attach up to ten reviewed snapshots. Update notes or status by selecting the case ID. Available statuses are Open, Investigating, Escalated and Closed. Closing requires a disposition. Severity and confidence come from the highest scored attached record. Host names come from matched local events. New evidence does not rewrite old snapshots.

Reports offers individual history and saved case packages through the selector. Use the page arrows to inspect PDF pages. PDF includes up to 100 matched fields per snapshot. Full package JSON preserves the complete matched evidence and selected provider fields. Package CSV is an indicator summary. The exposure page also offers a flat hits CSV. Report URLs are defanged. Hunt templates intentionally preserve executable literal semantics. Protect all downloads as sensitive records.

## Source access review

- [VirusTotal](https://docs.virustotal.com/reference/domains-object), [AbuseIPDB](https://docs.abuseipdb.com/) and [AlienVault OTX](https://otx.alienvault.com/api) use existing-report lookups. A 403 is an access denial. It cannot establish whether a paid tier would resolve it. No key, unsupported types, rate limits and missing records have separate statuses. Missing optional fields are omitted.
- [ThreatFox](https://threatfox.abuse.ch/api/) requires an Auth-Key. Enable only with authorization under applicable community fair-use or commercial terms. The optional adapter uses search_hash for MD5 or SHA-256. Associations are contextual, not independent proof of maliciousness.
- [URLhaus](https://urlhaus.abuse.ch/api/) and [MalwareBazaar](https://bazaar.abuse.ch/api/) require authenticated access with usage conditions. No additional access entitlement was assumed. These integrations are deferred. ThreatLens includes no sample retrieval.
- [RDAP](https://www.iana.org/assignments/rdap-dns/rdap-dns.xhtml) uses registry-dependent bootstrap routing. The current fixed-host policy excludes arbitrary registry discovery and redirects. Registration details are limited to returned provider fields.

The parser limits DNS and abuse reports to 50 entries each, OTX pulses to 30, ThreatFox associations to 50, sandbox summaries to 30 and vendor rows to 200. Individual string values are bounded. Detailed behavior, historical reputation series and separate premium relationship endpoints are unavailable.
