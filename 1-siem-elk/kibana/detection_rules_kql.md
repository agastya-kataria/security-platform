# Kibana Security Detection Rules (KQL / EQL)

Paste these into **Kibana → Security → Rules → Create new rule** (Custom query / EQL type)
against the `security-events-*` index pattern. These are the native-Kibana equivalents
of the 10 rules implemented in `detection-rules/rules.py`.

| # | Name | Type | Query | Severity | Threshold |
|---|------|------|-------|----------|-----------|
| R1 | Windows Brute Force Logon | Threshold | `os:"windows" and event_type:"logon" and status:"failure"` | High | ≥5 in 5m, group by `source_ip`,`user` |
| R2 | Linux SSH Brute Force | Threshold | `os:"linux" and event_type:"logon" and status:"failure"` | High | ≥5 in 5m, group by `source_ip`,`user` |
| R3 | Successful Logon After Brute Force | EQL | `sequence by source_ip, user with maxspan=10m [authentication where status=="failure"] [authentication where status=="success"]` | Critical | 5+ failures then 1 success |
| R4 | Windows Admin Group Add | Custom query | `event_category:"privilege_escalation" and os:"windows" and command_line:*administrators*` | High | — |
| R5 | Windows Token Manipulation | Custom query | `event_category:"privilege_escalation" and command_line:(*TokenManipulation* or *SeDebug*)` | Critical | — |
| R6 | Linux Privilege Escalation | Custom query | `event_category:"privilege_escalation" and os:"linux"` | High | — |
| R7 | Known Malicious Process | Custom query | `process_name:(*mimikatz* or *psexec* or *cobaltstrike* or *nc.exe*) or command_line:(*-enc* or *urlcache*)` | Critical | — |
| R8 | Malware C2 Beacon | Custom query | `event_category:"malware_execution" and event_type:"network_connection"` | High | — |
| R9 | Odd-Hour Logon (behavioral) | Custom query + ML job | `event_type:"logon" and status:"success"` scheduled 01:00-04:00, cross-referenced against a per-user baseline ML job | Medium | tune per environment |
| R10 | Security Log Cleared | Custom query | `event_category:"suspicious_activity" and message:*log was cleared*` | Critical | — |

## Rule actions (all rules)
- Create a case in Kibana Cases
- Send webhook to `#soc-alerts` Slack channel
- Tag with MITRE ATT&CK technique (stored per-rule, see `rules.py` `mitre_technique` field)

## Import
The dashboards in `dashboards/security-overview.ndjson` visualize alert volume by rule,
severity, host, and MITRE technique — import via
**Kibana → Stack Management → Saved Objects → Import**.
