# Release verification evidence

Captured from the local lab on **18–19 September 2026**, after the internship period.
These artifacts document the public edition's behavior at release time. The
verification commands are reproducible; counts and timestamps change with new runs.

| Evidence | What it establishes |
|---|---|
| [Model evaluation](model-evaluation.json) | Exact corpus/split counts, hashes, model parameters, independent metrics and baselines |
| [Application checks](checks.json) | 24 application regression tests, one Chromium test, lint/format and corpus-integrity checks |
| [Stack verification](stack.json) | Fresh Windows-format replay; seven real Linux authentication events; stable alert IDs after restart; Mailpit campaign delivery and reports |
| [Dashboard browser check](browser-dashboard.json) | Positive and negative host/severity/rule KQL filtering in actual Chromium |
| [Incident report](incident-report.md) | Report generated automatically from indexed alerts; includes earlier local test exercises |
| [Awareness report](awareness-report.md) | Completed two-recipient exercise with unique interaction totals |
| [Kibana screenshot](kibana-overview.png) | Actual event/alert dashboard; no synthetic UI rendering |
| [PhishGuard screenshot](phishguard-overview.png) | Actual campaign overview after acceptance exercises |

Reproduce with `make demo`, `make lint test integration browser`, and
`.venv/bin/python scripts/capture_screenshots.py`. The stack test creates a new
fictional two-recipient campaign and a fresh Linux lab identity each time. These
are local exercise results, not organizational incident or employee statistics.

Windows validation uses sanitized Winlogbeat-shaped fixtures, not a Windows host.
The Chromium extension regression uses a local stub scorer to deterministically
exercise warnings, races, and outages. The stack check separately verifies the
real trained URL and email API endpoints. The email corpus is historical and has
source/label confounding, documented in [data provenance](../DATASETS.md).
