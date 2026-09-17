# "Security Overview" Kibana Dashboard — build spec

Import `index-pattern.ndjson` first (Stack Management → Saved Objects → Import), then
build the dashboard "Security Overview" with these panels (Kibana → Visualize → Lens
unless noted). All panels use the `security-events-*` index pattern and `@timestamp`.

| Panel | Viz type | Config |
|---|---|---|
| Events over time | Bar (stacked) | X: `@timestamp` (date histogram, 1h), Break down by: `severity` |
| Alerts by rule | Horizontal bar | X: count, Y: `rule_name.keyword` (from `alerts-*` index) |
| Top attacker source IPs | Data table | Rows: `source_ip`, Metric: count, sorted desc, top 10 |
| Events by category | Pie/Donut | Slice by: `event_category` |
| Windows vs Linux volume | Metric x2 | Filter `os:windows` / `os:linux`, Metric: count |
| Failed vs successful logons | Bar | X: `status`, Break down by: `os` |
| Privilege escalation timeline | Bar | X: `@timestamp` (date histogram), Filter: `event_category:privilege_escalation` |
| Critical alerts (last 24h) | Saved search | Index `alerts-*`, filter `severity:critical`, sort by `first_seen` desc |
| MITRE ATT&CK technique heatmap | Data table | Rows: `mitre_technique`, Metric: count |

Set the dashboard time range to **Last 30 days** to match the sample dataset in
`log-generator/events.ndjson`, and add a `host` and `severity` control (Lens "Control
group") at the top for interactive filtering.

To load alerts into their own index for the "Alerts by rule" / "Critical alerts" panels:

```bash
curl -s -H "Content-Type: application/x-ndjson" \
  -XPOST "http://localhost:9200/alerts-demo/_bulk" \
  --data-binary @- < <(
    jq -c '{index:{}}, .' detection-rules/alerts.ndjson
  )
```
