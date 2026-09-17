"""
10 security detection rules covering:
  - Brute-force attacks       (R1-R3)
  - Privilege escalation      (R4-R6)
  - Malware execution         (R7-R8)
  - Suspicious activity       (R9-R10)

Each rule is a function: (events_df) -> list[dict alert]
Designed to run standalone (for demoing / grading) AND to mirror
Kibana Security "Detection Rules" (see ../kibana/detection_rules_kql.md
for the equivalent KQL/EQL you'd paste into Kibana).
"""
from collections import defaultdict
from datetime import timedelta
import pandas as pd

def _alert(rule_id, name, severity, mitre, group_key, events):
    first = events.iloc[0]
    return {
        "rule_id": rule_id,
        "rule_name": name,
        "severity": severity,
        "mitre_technique": mitre,
        "host": first.get("host"),
        "user": first.get("user"),
        "source_ip": first.get("source_ip"),
        "group_key": group_key,
        "event_count": len(events),
        "first_seen": events["@timestamp"].min(),
        "last_seen": events["@timestamp"].max(),
        "sample_message": first.get("message"),
    }

# ---------- Brute force ----------

def r1_windows_brute_force(df):
    alerts = []
    win_fail = df[(df.os == "windows") & (df.event_type == "logon") & (df.status == "failure")]
    for (ip, user), grp in win_fail.groupby(["source_ip", "user"]):
        grp = grp.sort_values("@timestamp")
        window_start = grp["@timestamp"].iloc[0]
        window = grp[grp["@timestamp"] <= window_start + timedelta(minutes=5)]
        if len(window) >= 5:
            alerts.append(_alert("R1", "Windows Brute Force Logon", "high",
                                  "T1110 Brute Force", f"{ip}->{user}", window))
    return alerts

def r2_linux_ssh_brute_force(df):
    alerts = []
    lin_fail = df[(df.os == "linux") & (df.event_type == "logon") & (df.status == "failure")]
    for (ip, user), grp in lin_fail.groupby(["source_ip", "user"]):
        grp = grp.sort_values("@timestamp")
        window_start = grp["@timestamp"].iloc[0]
        window = grp[grp["@timestamp"] <= window_start + timedelta(minutes=5)]
        if len(window) >= 5:
            alerts.append(_alert("R2", "Linux SSH Brute Force", "high",
                                  "T1110 Brute Force", f"{ip}->{user}", window))
    return alerts

def r3_brute_force_then_success(df):
    """Failed logons from an IP followed by a successful logon from same IP/user = likely compromise."""
    alerts = []
    for (ip, user), grp in df[df.event_type == "logon"].groupby(["source_ip", "user"]):
        grp = grp.sort_values("@timestamp")
        fails = grp[grp.status == "failure"]
        succ = grp[grp.status == "success"]
        if len(fails) >= 5 and len(succ) >= 1 and succ["@timestamp"].max() > fails["@timestamp"].min():
            alerts.append(_alert("R3", "Successful Logon After Brute Force (Likely Compromise)",
                                  "critical", "T1110 Brute Force", f"{ip}->{user}", grp))
    return alerts

# ---------- Privilege escalation ----------

def r4_windows_admin_group_add(df):
    hits = df[(df.event_category == "privilege_escalation") & (df.os == "windows") &
              (df.command_line.fillna("").str.contains("administrators", case=False))]
    return [_alert("R4", "User Added to Local Administrators Group", "high",
                    "T1098 Account Manipulation", row["host"] + ":" + row["user"], hits.loc[[i]])
            for i, row in hits.iterrows()]

def r5_windows_token_manipulation(df):
    hits = df[(df.event_category == "privilege_escalation") & (df.os == "windows") &
              (df.command_line.fillna("").str.contains("TokenManipulation|SeDebug", case=False))]
    return [_alert("R5", "Windows Access Token Manipulation", "critical",
                    "T1134 Access Token Manipulation", row["host"] + ":" + row["user"], hits.loc[[i]])
            for i, row in hits.iterrows()]

def r6_linux_privesc(df):
    hits = df[(df.event_category == "privilege_escalation") & (df.os == "linux")]
    return [_alert("R6", "Linux Privilege Escalation (sudo/SUID)", "high",
                    "T1548 Abuse Elevation Control Mechanism", row["host"] + ":" + row["user"], hits.loc[[i]])
            for i, row in hits.iterrows()]

# ---------- Malware execution ----------

MALWARE_SIGNATURES = ["mimikatz", "psexec", "cobaltstrike", "nc.exe", "-enc", "urlcache"]

def r7_known_malware_process(df):
    mask = df["process_name"].fillna("").str.lower().str.contains(
        "|".join(MALWARE_SIGNATURES)) | df["command_line"].fillna("").str.lower().str.contains(
        "|".join(MALWARE_SIGNATURES))
    hits = df[mask]
    return [_alert("R7", "Known Malicious Process Executed", "critical",
                    "T1204 User Execution / T1059", row["host"] + ":" + row["process_name"], hits.loc[[i]])
            for i, row in hits.iterrows()]

def r8_malware_outbound_beacon(df):
    hits = df[(df.event_category == "malware_execution") & (df.event_type == "network_connection")]
    return [_alert("R8", "Outbound Connection Following Suspicious Process Execution", "high",
                    "T1071 Application Layer Protocol (C2)", row["host"] + ":" + str(row.get("dest_ip")),
                    hits.loc[[i]]) for i, row in hits.iterrows()]

# ---------- Suspicious activity ----------

def r9_odd_hour_logon(df):
    """Flag odd-hour logons only for users who rarely log on at that hour (simple UEBA baseline),
    to avoid flooding on legitimate night-shift users."""
    d = df.copy()
    d["hour"] = pd.to_datetime(d["@timestamp"]).dt.hour
    odd = d[(d.event_type == "logon") & (d.status == "success") & (d.hour.between(1, 4))]
    per_user_odd_count = odd.groupby("user").size()
    threshold = max(2, int(per_user_odd_count.median()) if len(per_user_odd_count) else 2)
    rare_users = per_user_odd_count[per_user_odd_count <= threshold].index
    hits = odd[odd.user.isin(rare_users)]
    return [_alert("R9", "Logon at Unusual Hour by User with No Prior Night Activity", "medium",
                    "T1078 Valid Accounts", row["host"] + ":" + row["user"], hits.loc[[i]])
            for i, row in hits.iterrows()]

def r10_log_clearing(df):
    hits = df[(df.event_category == "suspicious_activity") &
              (df["message"].fillna("").str.contains("log was cleared", case=False))]
    return [_alert("R10", "Security Log Cleared (Anti-Forensics)", "critical",
                    "T1070 Indicator Removal", row["host"] + ":" + row["user"], hits.loc[[i]])
            for i, row in hits.iterrows()]

ALL_RULES = [
    r1_windows_brute_force, r2_linux_ssh_brute_force, r3_brute_force_then_success,
    r4_windows_admin_group_add, r5_windows_token_manipulation, r6_linux_privesc,
    r7_known_malware_process, r8_malware_outbound_beacon,
    r9_odd_hour_logon, r10_log_clearing,
]
