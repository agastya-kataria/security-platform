# Security Platform

Sanitized security engineering work from my CRIS (Centre for Railway Information
Systems) internship, May–August 2026. This public edition uses generated lab events
and public research datasets. It contains no CRIS logs, infrastructure details, or
employee records, and does not imply institutional endorsement.

- `1-siem-elk`: Windows/Linux logs, detections, dashboards, and incident reports.
- `2-phishing-ml`: URL and email classifiers, local API, and browser warnings.
- `3-phishguard`: phishing awareness campaigns and interaction reporting.

## Baseline status

The imported baseline has working offline detection, prediction examples, and a
seeded campaign dashboard. ELK integration, browser permissions, model evaluation,
and sandbox email delivery need completion. Existing model metrics are not release
benchmarks: the original evaluation reused domains across training and test sets,
and email training data was synthetic.

Generated logs, databases, datasets, and model binaries are excluded from Git.
Reproducible setup and release verification are being added.

## License

Project code is MIT licensed. Research datasets retain their own licenses.
