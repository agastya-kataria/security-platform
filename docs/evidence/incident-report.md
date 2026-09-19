# Security Incident Report
**Generated:** 2026-09-18T13:48:11.688012+00:00
**Total alerts:** 30

## Summary by severity

| Severity | Count |
|---|---|
| critical | 9 |
| high | 21 |

## Alerts by rule

| Rule | Count |
|---|---|
| Successful login after brute force | 9 |
| Linux login brute force | 5 |
| Windows login brute force | 4 |
| Local administrator membership change | 4 |
| Suspicious process execution signature | 4 |
| Network connection after suspicious process | 4 |

## CRITICAL severity findings

### Successful login after brute force (R3)
- **Host:** 380ac9d64a66
- **User:** labuser
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:33:06.032172+00:00 → 2026-09-18T13:33:21.417298+00:00 (6 events)
- **Evidence:** 2026-09-18T13:33:21.417298+00:00 380ac9d64a66 sshd[39]: Accepted password for labuser from 127.0.0.1 port 58896 ssh2
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

### Successful login after brute force (R3)
- **Host:** windows-fixture
- **User:** lab-user
- **Source IP:** 192.0.2.50
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:40:06.185707+00:00 → 2026-09-18T13:40:11.185707+00:00 (6 events)
- **Evidence:** Fixture: successful logon
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

### Successful login after brute force (R3)
- **Host:** windows-fixture-f50345f1
- **User:** lab-user
- **Source IP:** 192.0.2.50
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:41:16.757106+00:00 → 2026-09-18T13:41:21.757106+00:00 (6 events)
- **Evidence:** Fixture: successful logon
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

### Successful login after brute force (R3)
- **Host:** 380ac9d64a66
- **User:** laba3e78a5f
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:42:02.711787+00:00 → 2026-09-18T13:42:19.050429+00:00 (6 events)
- **Evidence:** 2026-09-18T13:42:19.050429+00:00 380ac9d64a66 sshd[91]: Accepted password for laba3e78a5f from 127.0.0.1 port 49604 ssh2
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

### Successful login after brute force (R3)
- **Host:** windows-fixture-679b8aac
- **User:** lab-user
- **Source IP:** 192.0.2.50
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:44:41.729473+00:00 → 2026-09-18T13:44:46.729473+00:00 (6 events)
- **Evidence:** Fixture: successful logon
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

### Successful login after brute force (R3)
- **Host:** 380ac9d64a66
- **User:** labb073a8f0
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:45:24.218920+00:00 → 2026-09-18T13:45:42.394240+00:00 (6 events)
- **Evidence:** 2026-09-18T13:45:42.394240+00:00 380ac9d64a66 sshd[143]: Accepted password for labb073a8f0 from 127.0.0.1 port 48536 ssh2
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

### Successful login after brute force (R3)
- **Host:** 1ffa9fa289f7
- **User:** labuser
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:45:46.345550+00:00 → 2026-09-18T13:46:02.041215+00:00 (6 events)
- **Evidence:** 2026-09-18T13:46:02.041215+00:00 1ffa9fa289f7 sshd[41]: Accepted password for labuser from 127.0.0.1 port 60026 ssh2
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

### Successful login after brute force (R3)
- **Host:** windows-fixture-c9c55a0d
- **User:** lab-user
- **Source IP:** 192.0.2.50
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:46:36.593627+00:00 → 2026-09-18T13:46:41.593627+00:00 (6 events)
- **Evidence:** Fixture: successful logon
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

### Successful login after brute force (R3)
- **Host:** 1ffa9fa289f7
- **User:** lab470478e6
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:47:27.600987+00:00 → 2026-09-18T13:47:48.800303+00:00 (6 events)
- **Evidence:** 2026-09-18T13:47:48.800303+00:00 1ffa9fa289f7 sshd[93]: Accepted password for lab470478e6 from 127.0.0.1 port 39336 ssh2
- **Recommended action:** Force password reset for affected account; review session activity; isolate host.

## HIGH severity findings

### Linux login brute force (R2)
- **Host:** 380ac9d64a66
- **User:** labuser
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:33:06.032172+00:00 → 2026-09-18T13:33:17.976698+00:00 (5 events)
- **Evidence:** 2026-09-18T13:33:17.976698+00:00 380ac9d64a66 sshd[31]: Failed password for labuser from 127.0.0.1 port 58878 ssh2
- **Recommended action:** Block source IP; disable password auth for SSH (key-only); review fail2ban config.

### Windows login brute force (R1)
- **Host:** windows-fixture
- **User:** lab-user
- **Source IP:** 192.0.2.50
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:40:06.185707+00:00 → 2026-09-18T13:40:10.185707+00:00 (5 events)
- **Evidence:** Fixture: failed logon
- **Recommended action:** Block source IP at perimeter firewall; enforce account lockout policy; enable MFA.

### Local administrator membership change (R4)
- **Host:** windows-fixture
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1098
- **Window:** 2026-09-18T13:40:12.185707+00:00 → 2026-09-18T13:40:12.185707+00:00 (1 events)
- **Evidence:** Fixture: administrator group membership change
- **Recommended action:** Revert unauthorized group membership change; audit who made the change; require change-ticket for admin group edits.

### Suspicious process execution signature (R7)
- **Host:** windows-fixture
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1059
- **Window:** 2026-09-18T13:40:13.185707+00:00 → 2026-09-18T13:40:13.185707+00:00 (1 events)
- **Evidence:** Fixture: Sysmon event 1
- **Recommended action:** Isolate host; run full AV/EDR scan; capture memory image for forensics.

### Network connection after suspicious process (R8)
- **Host:** windows-fixture
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1071
- **Window:** 2026-09-18T13:40:13.185707+00:00 → 2026-09-18T13:40:14.185707+00:00 (2 events)
- **Evidence:** Fixture: Sysmon event 3
- **Recommended action:** Block destination IP at firewall/proxy; isolate host; hunt for lateral movement.

### Windows login brute force (R1)
- **Host:** windows-fixture-f50345f1
- **User:** lab-user
- **Source IP:** 192.0.2.50
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:41:16.757106+00:00 → 2026-09-18T13:41:20.757106+00:00 (5 events)
- **Evidence:** Fixture: failed logon
- **Recommended action:** Block source IP at perimeter firewall; enforce account lockout policy; enable MFA.

### Local administrator membership change (R4)
- **Host:** windows-fixture-f50345f1
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1098
- **Window:** 2026-09-18T13:41:22.757106+00:00 → 2026-09-18T13:41:22.757106+00:00 (1 events)
- **Evidence:** Fixture: administrator group membership change
- **Recommended action:** Revert unauthorized group membership change; audit who made the change; require change-ticket for admin group edits.

### Suspicious process execution signature (R7)
- **Host:** windows-fixture-f50345f1
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1059
- **Window:** 2026-09-18T13:41:23.757106+00:00 → 2026-09-18T13:41:23.757106+00:00 (1 events)
- **Evidence:** Fixture: Sysmon event 1
- **Recommended action:** Isolate host; run full AV/EDR scan; capture memory image for forensics.

### Network connection after suspicious process (R8)
- **Host:** windows-fixture-f50345f1
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1071
- **Window:** 2026-09-18T13:41:23.757106+00:00 → 2026-09-18T13:41:24.757106+00:00 (2 events)
- **Evidence:** Fixture: Sysmon event 3
- **Recommended action:** Block destination IP at firewall/proxy; isolate host; hunt for lateral movement.

### Linux login brute force (R2)
- **Host:** 380ac9d64a66
- **User:** laba3e78a5f
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:42:02.711787+00:00 → 2026-09-18T13:42:14.949207+00:00 (5 events)
- **Evidence:** 2026-09-18T13:42:14.949207+00:00 380ac9d64a66 sshd[83]: Failed password for laba3e78a5f from 127.0.0.1 port 34168 ssh2
- **Recommended action:** Block source IP; disable password auth for SSH (key-only); review fail2ban config.

### Windows login brute force (R1)
- **Host:** windows-fixture-679b8aac
- **User:** lab-user
- **Source IP:** 192.0.2.50
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:44:41.729473+00:00 → 2026-09-18T13:44:45.729473+00:00 (5 events)
- **Evidence:** Fixture: failed logon
- **Recommended action:** Block source IP at perimeter firewall; enforce account lockout policy; enable MFA.

### Local administrator membership change (R4)
- **Host:** windows-fixture-679b8aac
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1098
- **Window:** 2026-09-18T13:44:47.729473+00:00 → 2026-09-18T13:44:47.729473+00:00 (1 events)
- **Evidence:** Fixture: administrator group membership change
- **Recommended action:** Revert unauthorized group membership change; audit who made the change; require change-ticket for admin group edits.

### Suspicious process execution signature (R7)
- **Host:** windows-fixture-679b8aac
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1059
- **Window:** 2026-09-18T13:44:48.729473+00:00 → 2026-09-18T13:44:48.729473+00:00 (1 events)
- **Evidence:** Fixture: Sysmon event 1
- **Recommended action:** Isolate host; run full AV/EDR scan; capture memory image for forensics.

### Network connection after suspicious process (R8)
- **Host:** windows-fixture-679b8aac
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1071
- **Window:** 2026-09-18T13:44:48.729473+00:00 → 2026-09-18T13:44:49.729473+00:00 (2 events)
- **Evidence:** Fixture: Sysmon event 3
- **Recommended action:** Block destination IP at firewall/proxy; isolate host; hunt for lateral movement.

### Linux login brute force (R2)
- **Host:** 380ac9d64a66
- **User:** labb073a8f0
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:45:24.218920+00:00 → 2026-09-18T13:45:37.987469+00:00 (5 events)
- **Evidence:** 2026-09-18T13:45:37.987469+00:00 380ac9d64a66 sshd[135]: Failed password for labb073a8f0 from 127.0.0.1 port 48524 ssh2
- **Recommended action:** Block source IP; disable password auth for SSH (key-only); review fail2ban config.

### Linux login brute force (R2)
- **Host:** 1ffa9fa289f7
- **User:** labuser
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:45:46.345550+00:00 → 2026-09-18T13:45:57.792147+00:00 (5 events)
- **Evidence:** 2026-09-18T13:45:57.792147+00:00 1ffa9fa289f7 sshd[33]: Failed password for labuser from 127.0.0.1 port 60014 ssh2
- **Recommended action:** Block source IP; disable password auth for SSH (key-only); review fail2ban config.

### Windows login brute force (R1)
- **Host:** windows-fixture-c9c55a0d
- **User:** lab-user
- **Source IP:** 192.0.2.50
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:46:36.593627+00:00 → 2026-09-18T13:46:40.593627+00:00 (5 events)
- **Evidence:** Fixture: failed logon
- **Recommended action:** Block source IP at perimeter firewall; enforce account lockout policy; enable MFA.

### Local administrator membership change (R4)
- **Host:** windows-fixture-c9c55a0d
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1098
- **Window:** 2026-09-18T13:46:42.593627+00:00 → 2026-09-18T13:46:42.593627+00:00 (1 events)
- **Evidence:** Fixture: administrator group membership change
- **Recommended action:** Revert unauthorized group membership change; audit who made the change; require change-ticket for admin group edits.

### Suspicious process execution signature (R7)
- **Host:** windows-fixture-c9c55a0d
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1059
- **Window:** 2026-09-18T13:46:43.593627+00:00 → 2026-09-18T13:46:43.593627+00:00 (1 events)
- **Evidence:** Fixture: Sysmon event 1
- **Recommended action:** Isolate host; run full AV/EDR scan; capture memory image for forensics.

### Network connection after suspicious process (R8)
- **Host:** windows-fixture-c9c55a0d
- **User:** lab-user
- **Source IP:**
- **MITRE ATT&CK:** T1071
- **Window:** 2026-09-18T13:46:43.593627+00:00 → 2026-09-18T13:46:44.593627+00:00 (2 events)
- **Evidence:** Fixture: Sysmon event 3
- **Recommended action:** Block destination IP at firewall/proxy; isolate host; hunt for lateral movement.

### Linux login brute force (R2)
- **Host:** 1ffa9fa289f7
- **User:** lab470478e6
- **Source IP:** 127.0.0.1
- **MITRE ATT&CK:** T1110
- **Window:** 2026-09-18T13:47:27.600987+00:00 → 2026-09-18T13:47:41.709679+00:00 (5 events)
- **Evidence:** 2026-09-18T13:47:41.709679+00:00 1ffa9fa289f7 sshd[85]: Failed password for lab470478e6 from 127.0.0.1 port 49216 ssh2
- **Recommended action:** Block source IP; disable password auth for SSH (key-only); review fail2ban config.
