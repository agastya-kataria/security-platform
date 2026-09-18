#!/usr/bin/env python3
"""
Generates realistic Windows (Security Event Log style) and Linux (auth.log / syslog style)
security events, with injected attack patterns:
  - brute-force login attempts
  - privilege escalation
  - malware execution
  - suspicious / anomalous activity
Output: newline-delimited JSON (NDJSON), one event per line -> ready for Logstash/Filebeat
or direct bulk-load into Elasticsearch.

Usage:
    python3 generate_logs.py --count 100000 --out events.ndjson
"""

import argparse
import json
import random
import uuid
from datetime import datetime, timedelta, timezone

USERS = ["jsmith", "agupta", "mchen", "root", "admin", "svc_backup", "dev1", "guest"]
HOSTS_WIN = ["WIN-DC01", "WIN-FS02", "WIN-WKS-07", "WIN-WKS-15"]
HOSTS_LINUX = ["lnx-web01", "lnx-db02", "lnx-app03", "lnx-bastion"]
LEGIT_PROCS = ["explorer.exe", "chrome.exe", "outlook.exe", "bash", "sshd", "nginx", "python3"]
MALWARE_PROCS = [
    "mimikatz.exe",
    "psexec.exe",
    "cobaltstrike.exe",
    "nc.exe",
    "powershell.exe -enc",
    "certutil.exe -urlcache",
    "wget /tmp/.x",
]


def rand_ip(internal=True):
    if internal:
        return f"10.0.{random.randint(0, 20)}.{random.randint(2, 254)}"
    return f"{random.randint(20, 220)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def base_event(ts, os_, host, user, event_type, category, severity, **extra):
    ev = {
        "@timestamp": ts.isoformat(),
        "event_id": str(uuid.uuid4()),
        "os": os_,
        "host": host,
        "user": user,
        "event_type": event_type,
        "event_category": category,
        "severity": severity,
        "source_ip": rand_ip(),
        "dest_ip": rand_ip(),
    }
    ev.update(extra)
    return ev


def normal_events(n, start):
    events = []
    for _ in range(n):
        ts = start + timedelta(seconds=random.randint(0, 30 * 24 * 3600))
        if random.random() < 0.5:
            host = random.choice(HOSTS_WIN)
            user = random.choice(USERS)
            events.append(
                base_event(
                    ts,
                    "windows",
                    host,
                    user,
                    "logon",
                    "authentication",
                    "info",
                    logon_type=random.choice(["2", "3", "10"]),
                    process_name="winlogon.exe",
                    status="success",
                    message=f"An account was successfully logged on. User: {user}",
                )
            )
        else:
            host = random.choice(HOSTS_LINUX)
            user = random.choice(USERS)
            events.append(
                base_event(
                    ts,
                    "linux",
                    host,
                    user,
                    "logon",
                    "authentication",
                    "info",
                    process_name="sshd",
                    status="success",
                    message=f"Accepted password for {user} from ssh",
                )
            )
    return events


def brute_force_events(start):
    """Rapid failed logons from one IP against one/several accounts, then a success."""
    events = []
    attacker_ip = rand_ip(internal=False)
    host = random.choice(HOSTS_WIN + HOSTS_LINUX)
    os_ = "windows" if host in HOSTS_WIN else "linux"
    target_user = random.choice(USERS)
    ts = start + timedelta(seconds=random.randint(0, 30 * 24 * 3600))
    n_attempts = random.randint(8, 25)
    for i in range(n_attempts):
        events.append(
            base_event(
                ts + timedelta(seconds=i * 3),
                os_,
                host,
                target_user,
                "logon",
                "authentication",
                "medium",
                source_ip=attacker_ip,
                logon_type="3" if os_ == "windows" else None,
                process_name="sshd" if os_ == "linux" else "winlogon.exe",
                status="failure",
                message=f"Failed login attempt for {target_user} from {attacker_ip}",
            )
        )
    if random.random() < 0.4:  # attacker eventually succeeds
        events.append(
            base_event(
                ts + timedelta(seconds=n_attempts * 3 + 5),
                os_,
                host,
                target_user,
                "logon",
                "authentication",
                "high",
                source_ip=attacker_ip,
                status="success",
                message=f"Login succeeded for {target_user} from {attacker_ip} after repeated failures",
            )
        )
    return events


def privilege_escalation_events(start):
    events = []
    host = random.choice(HOSTS_WIN + HOSTS_LINUX)
    os_ = "windows" if host in HOSTS_WIN else "linux"
    user = random.choice(USERS)
    ts = start + timedelta(seconds=random.randint(0, 30 * 24 * 3600))
    if os_ == "windows":
        events.append(
            base_event(
                ts,
                os_,
                host,
                user,
                "privilege_use",
                "privilege_escalation",
                "high",
                process_name="whoami.exe /priv",
                command_line="net localgroup administrators " + user + " /add",
                status="success",
                message=f"User {user} added to local Administrators group",
            )
        )
        events.append(
            base_event(
                ts + timedelta(seconds=2),
                os_,
                host,
                user,
                "token_manipulation",
                "privilege_escalation",
                "critical",
                process_name="powershell.exe",
                command_line="Invoke-TokenManipulation -ImpersonateUser SYSTEM",
                status="success",
                message="SeDebugPrivilege used to impersonate SYSTEM token",
            )
        )
    else:
        events.append(
            base_event(
                ts,
                os_,
                host,
                user,
                "sudo_exec",
                "privilege_escalation",
                "high",
                process_name="sudo",
                command_line="sudo su -",
                status="success",
                message=f"{user} executed sudo su - to obtain root shell",
            )
        )
        events.append(
            base_event(
                ts + timedelta(seconds=2),
                os_,
                host,
                "root",
                "setuid_binary",
                "privilege_escalation",
                "critical",
                process_name="chmod",
                command_line="chmod u+s /tmp/rootshell",
                status="success",
                message="SUID bit set on suspicious binary in /tmp",
            )
        )
    return events


def malware_execution_events(start):
    events = []
    host = random.choice(HOSTS_WIN + HOSTS_LINUX)
    os_ = "windows" if host in HOSTS_WIN else "linux"
    user = random.choice(USERS)
    ts = start + timedelta(seconds=random.randint(0, 30 * 24 * 3600))
    proc = random.choice(MALWARE_PROCS)
    events.append(
        base_event(
            ts,
            os_,
            host,
            user,
            "process_creation",
            "malware_execution",
            "critical",
            process_name=proc.split()[0],
            command_line=proc,
            status="success",
            message=f"Suspicious process executed: {proc}",
        )
    )
    events.append(
        base_event(
            ts + timedelta(seconds=1),
            os_,
            host,
            user,
            "network_connection",
            "malware_execution",
            "high",
            dest_ip=rand_ip(internal=False),
            process_name=proc.split()[0],
            message=f"Outbound connection from {proc.split()[0]} to unknown external host",
        )
    )
    return events


def suspicious_activity_events(start):
    events = []
    host = random.choice(HOSTS_WIN + HOSTS_LINUX)
    os_ = "windows" if host in HOSTS_WIN else "linux"
    user = random.choice(USERS)
    ts = start + timedelta(seconds=random.randint(0, 30 * 24 * 3600))
    kind = random.choice(
        ["odd_hour_logon", "impossible_travel", "mass_file_access", "log_clearing"]
    )
    if kind == "odd_hour_logon":
        odd_ts = ts.replace(hour=random.choice([1, 2, 3, 4]))
        events.append(
            base_event(
                odd_ts,
                os_,
                host,
                user,
                "logon",
                "suspicious_activity",
                "medium",
                status="success",
                message=f"Logon by {user} at unusual hour ({odd_ts.hour}:00)",
            )
        )
    elif kind == "impossible_travel":
        ip1, ip2 = rand_ip(False), rand_ip(False)
        events.append(
            base_event(
                ts,
                os_,
                host,
                user,
                "logon",
                "suspicious_activity",
                "high",
                source_ip=ip1,
                status="success",
                message=f"Logon from {ip1}",
            )
        )
        events.append(
            base_event(
                ts + timedelta(minutes=4),
                os_,
                host,
                user,
                "logon",
                "suspicious_activity",
                "high",
                source_ip=ip2,
                status="success",
                message=f"Logon from geographically distant IP {ip2} 4 min later",
            )
        )
    elif kind == "mass_file_access":
        events.append(
            base_event(
                ts,
                os_,
                host,
                user,
                "file_access",
                "suspicious_activity",
                "medium",
                process_name="robocopy.exe" if os_ == "windows" else "tar",
                message=f"{user} accessed 500+ files in under 60 seconds (possible data staging)",
            )
        )
    else:
        events.append(
            base_event(
                ts,
                os_,
                host,
                user,
                "log_clear",
                "suspicious_activity",
                "critical",
                process_name="wevtutil.exe" if os_ == "windows" else "shred",
                command_line="wevtutil cl Security"
                if os_ == "windows"
                else "shred -u /var/log/auth.log",
                message="Security event log was cleared (possible anti-forensics)",
            )
        )
    return events


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=100000, help="approx total events")
    ap.add_argument("--out", default="events.ndjson")
    ap.add_argument(
        "--attack-ratio",
        type=float,
        default=0.02,
        help="fraction of 'incidents' (each incident = a burst of related events)",
    )
    args = ap.parse_args()

    random.seed(42)
    start = datetime.now(timezone.utc) - timedelta(days=30)

    n_incidents = int(args.count * args.attack_ratio / 6)  # each incident ~ several events
    normal_n = args.count - n_incidents * 6

    all_events = normal_events(normal_n, start)
    generators = [
        brute_force_events,
        privilege_escalation_events,
        malware_execution_events,
        suspicious_activity_events,
    ]
    for _ in range(n_incidents):
        all_events.extend(random.choice(generators)(start))

    all_events.sort(key=lambda e: e["@timestamp"])

    with open(args.out, "w") as f:
        for ev in all_events:
            f.write(json.dumps(ev) + "\n")

    print(f"Wrote {len(all_events)} events to {args.out}")
    print(f"  Incidents injected: {n_incidents} (brute force / privesc / malware / suspicious)")


if __name__ == "__main__":
    main()
