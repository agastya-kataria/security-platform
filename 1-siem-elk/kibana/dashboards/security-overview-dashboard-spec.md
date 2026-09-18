# Security overview dashboard

`security-overview.ndjson` contains two data views, six visualizations, and the
dashboard. Setup imports it automatically and checks the import result. To recreate
the saved objects from source, run `.venv/bin/python scripts/build_dashboard.py`.

Panels cover event volume over time, alerts by rule and severity, affected hosts,
Windows/Linux volume, and ATT&CK technique counts. Native time, KQL, and **Add filter**
controls are available for investigation. See `../detection_rules_kql.md` for examples.
