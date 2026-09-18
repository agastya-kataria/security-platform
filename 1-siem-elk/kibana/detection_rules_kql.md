# Investigating detections in Kibana

The Python worker owns correlation and alert generation. These KQL examples filter
its results; they are not equivalent native Elastic Security detection rules.

| Investigation | Data view | KQL |
|---|---|---|
| Brute-force alerts | security-alerts | `rule_id: (R1 or R2 or R3)` |
| Potential privilege escalation | security-alerts | `rule_id: (R4 or R5 or R6)` |
| Suspicious process/network activity | security-alerts | `rule_id: (R7 or R8)` |
| Night-login baseline deviations | security-alerts | `rule_id: R9` |
| Log clearing | security-alerts | `rule_id: R10` |
| Failed authentication | security-events-* | `event_type: logon and status: failure` |

Use the dashboard's **Add filter** control to select `host`, `severity`, or `rule_id`,
and its time picker to constrain the investigation. Rule filters select alert
records; event panels have no `rule_id` and become empty under that filter.
Native Cases, Slack actions, and Elastic ML jobs are not configured by this lab.
