# Architecture and boundaries

```mermaid
flowchart LR
  W[Winlogbeat / Windows fixtures] --> L[Logstash normalizer]
  X[Linux sshd auth.log] --> F[Filebeat] --> L
  J[Generated NDJSON] --> L
  L --> E[Elasticsearch events]
  E --> D[Python detector]
  D --> A[Elasticsearch alerts]
  A --> K[Kibana]
  E --> K
  A --> R[Incident report]
  U[Public URL and email corpora] --> T[Shared features and training]
  T --> M[Local model artifacts]
  M --> P[Prediction API]
  B[Chromium extension] --> P
  G[PhishGuard] --> S[SQLite campaigns and events]
  G --> H[Mailpit sandbox]
  H --> I[Recipient interactions] --> G
```

## Event processing

Logstash accepts Beats, NDJSON files, and an HTTP fixture endpoint. Its Ruby adapter
normalizes Windows Security/Sysmon/PowerShell records and Linux SSH/sudo messages
into explicit scalar fields. Original records remain in an unindexed `original`
field. Mapping failures have a separate error index. Stable event IDs make file
replay idempotent.

The worker reads a seven-day event history, evaluates the shared rules, and emits
alerts whose last evidence falls within fifteen minutes of the polling cutoff.
Older logs can be evaluated with the offline CLI. Events more than fifteen minutes
late may therefore require offline investigation. This is a small lab polling
worker, not a distributed streaming processor.

Alert IDs derive from rule and evidence IDs. Bulk-write failures retain the
checkpoint. Reports and checkpoints are replaced atomically after successful
indexing, so restart/replay updates existing alert documents. The odd-hour rule
uses UTC, at least twenty earlier-day successful logins, and a seven-day baseline.
The process/network rule uses a process identifier when present, otherwise a name;
name-only correlation is weaker and should be interpreted accordingly.

## Campaign processing

Campaigns progress from draft to launched to completed. Each selected participant
has one delivery record and an unguessable tracking token. SMTP failures do not
count as sent. Successful items are not resent on retry. A process interruption
between SMTP acceptance and the database update can leave `sending` records;
those uncertain outcomes are not automatically retried.

Each event type is unique per delivery at the database level. Reports count unique
recipients, with delivered recipients as the denominator. Open, click, submission,
and report events are independent; the application never fabricates a missing
open. Completing a campaign freezes its report and expires tracking interactions.

## Local deployment

All host ports bind to loopback. Elasticsearch security is disabled only for this
local lab; operator pages have CSRF protection but no account authentication.
Mail delivery is restricted to local Mailpit. This configuration is not suitable
for an Internet-facing deployment. The browser sends URLs only to the local API;
the API neither visits destinations nor retains submitted URLs/email bodies.

The public database is created under `artifacts/phishguard`; the old imported demo
database is not used or migrated. Seeding adds fictional participants/templates
without clearing existing campaigns. `docker compose down` preserves named volumes
and local artifacts. The repository does not run destructive resets automatically.
