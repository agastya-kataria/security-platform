# Security event monitoring

Run the complete local stack from the repository root with `make demo`.
Kibana: <http://localhost:5601/app/dashboards#/view/security-overview>.

## Collection

- Windows: `collectors/winlogbeat.yml` collects Security events 4624, 4625, 4688,
  4732, and 1102, plus optional Sysmon process/network and PowerShell script events.
  Enable the relevant Windows audit policies and command-line logging separately.
  Only fixture replay is verified in this release; live Windows collection is unverified.
- Linux: `collectors/filebeat.yml` tails authentication logs. The Docker `lab`
  profile runs a real local sshd and exercises failed/successful authentication.
  Its credentials are fictional and its SSH port is not published.
- NDJSON: place normalized event files in `artifacts/siem/ingest` before starting
  Logstash. File progress is persisted; use a new file for a new replay.
- HTTP: `http://localhost:18081` accepts lab JSON events.

Collectors use the existing flat event schema: timezone-aware `@timestamp`, scalar
`host`, `os` (`windows`/`linux`), `event_type`, and optional user/process/authentication
fields. Logstash preserves originals and adds `ingested_at`. The exact mappings and
normalization rules are checked in alongside the pipeline.

## Detection and reports

The worker polls every 15 seconds. It indexes stable alert IDs into `security-alerts`
and writes `artifacts/siem/incident-report.md`. See [architecture](../docs/ARCHITECTURE.md)
for correlation windows and late-event limits.

For an independent offline run:

```sh
.venv/bin/python 1-siem-elk/log-generator/generate_logs.py --count 10000 --out artifacts/siem/events.ndjson
.venv/bin/python 1-siem-elk/detection-rules/engine.py --events artifacts/siem/events.ndjson --out artifacts/siem/alerts.ndjson
.venv/bin/python 1-siem-elk/incident-reports/report_generator.py --alerts artifacts/siem/alerts.ndjson --out artifacts/siem/offline-report.md
```

Signatures indicate suspicious behavior, not confirmed malware or compromise.
Legitimate administration can match them; investigate the original event evidence.
