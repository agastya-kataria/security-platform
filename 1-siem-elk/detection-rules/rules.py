"""Telemetry-based lab detections. Signatures indicate suspicion, not attribution."""

import hashlib
import re
from collections import defaultdict, deque
from datetime import timedelta


def alert(rule_id, name, severity, technique, events):
    first, last = events[0], events[-1]
    # Identity depends on evidence, never the worker's execution time.
    key = "|".join([rule_id, *[e["event_id"] for e in events]])
    return {
        "alert_id": hashlib.sha256(key.encode()).hexdigest(),
        "@timestamp": last["@timestamp"].isoformat(),
        "rule_id": rule_id,
        "rule_name": name,
        "severity": severity,
        "mitre_technique": technique,
        "host": first["host"],
        "user": first.get("user", ""),
        "source_ip": first.get("source_ip", ""),
        "event_count": len(events),
        "first_seen": first["@timestamp"].isoformat(),
        "last_seen": last["@timestamp"].isoformat(),
        "evidence_ids": [e["event_id"] for e in events],
        "sample_message": last.get("message", ""),
    }


def groups(events):
    grouped = defaultdict(list)
    for event in events:
        if event.get("source_ip") and event.get("user"):
            grouped[(event["os"], event["host"], event["source_ip"], event["user"])].append(event)
    return grouped.values()


def brute_force(events, operating_system):
    out = []
    candidates = [
        e
        for e in events
        if e["os"] == operating_system
        and e["event_type"] == "logon"
        and e.get("status") == "failure"
    ]
    for group in groups(candidates):
        window = deque()
        latched = False
        for event in sorted(group, key=lambda e: e["@timestamp"]):
            cutoff = event["@timestamp"] - timedelta(minutes=5)
            while window and window[0]["@timestamp"] < cutoff:
                window.popleft()
            if len(window) < 4:
                latched = False
            window.append(event)
            if len(window) >= 5 and not latched:
                out.append(
                    alert(
                        "R1" if operating_system == "windows" else "R2",
                        f"{operating_system.title()} login brute force",
                        "high",
                        "T1110",
                        list(window)[-5:],
                    )
                )
                latched = True
    return out


def r1_windows_brute_force(events):
    return brute_force(events, "windows")


def r2_linux_ssh_brute_force(events):
    return brute_force(events, "linux")


def r3_brute_force_then_success(events):
    out = []
    for group in groups([e for e in events if e["event_type"] == "logon"]):
        failures = deque()
        for event in sorted(group, key=lambda e: e["@timestamp"]):
            cutoff = event["@timestamp"] - timedelta(minutes=10)
            while failures and failures[0]["@timestamp"] < cutoff:
                failures.popleft()
            if event.get("status") == "failure":
                failures.append(event)
            elif event.get("status") == "success":
                # A qualifying burst must fit in five minutes and precede success.
                for start in range(max(0, len(failures) - 4)):
                    burst = list(failures)[start : start + 5]
                    if (
                        len(burst) == 5
                        and burst[-1]["@timestamp"] < event["@timestamp"]
                        and burst[-1]["@timestamp"] - burst[0]["@timestamp"] <= timedelta(minutes=5)
                    ):
                        out.append(
                            alert(
                                "R3",
                                "Successful login after brute force",
                                "critical",
                                "T1110",
                                [*burst, event],
                            )
                        )
                        break
                failures.clear()
    return out


def singles(events, rule_id, name, severity, technique, predicate):
    return [alert(rule_id, name, severity, technique, [e]) for e in events if predicate(e)]


def command(event):
    return str(event.get("command_line") or "").lower()


def r4_windows_admin_group_add(events):
    return singles(
        events,
        "R4",
        "Local administrator membership change",
        "high",
        "T1098",
        lambda e: (
            e["os"] == "windows"
            and (
                (
                    str(e.get("event_code")) == "4732"
                    and str(e.get("target_group_sid")) == "S-1-5-32-544"
                )
                or bool(
                    re.search(
                        r"\bnet(?:\.exe)?\s+localgroup\s+administrators\b.*\s/add\b", command(e)
                    )
                )
            )
        ),
    )


def r5_windows_token_manipulation(events):
    return singles(
        events,
        "R5",
        "Suspicious token manipulation command",
        "high",
        "T1134",
        lambda e: (
            e["os"] == "windows"
            and bool(re.search(r"invoke-tokenmanipulation|impersonateuser\s+system", command(e)))
        ),
    )


def r6_linux_privesc(events):
    return singles(
        events,
        "R6",
        "Potential Linux privilege escalation",
        "high",
        "T1548",
        lambda e: (
            e["os"] == "linux"
            and bool(
                re.search(
                    r"\bsudo\s+(?:-\S+\s+)*su\b|\bchmod\s+(?:u\+s|[467][0-7]{3})\s+/(?:tmp|var/tmp)/",
                    command(e),
                )
            )
        ),
    )


PROCESS_PATTERN = re.compile(
    r"\b(?:mimikatz|cobaltstrike|nc)\.exe\b|powershell(?:\.exe)?\s+-(?:enc|encodedcommand)\b|certutil(?:\.exe)?\s+-urlcache\b",
    re.I,
)


def suspicious_process(event):
    return event["event_type"] in {
        "process_creation",
        "token_manipulation",
        "sudo_exec",
        "setuid_binary",
    } and bool(PROCESS_PATTERN.search(f"{event.get('process_name', '')} {command(event)}"))


def r7_known_malware_process(events):
    return singles(
        events, "R7", "Suspicious process execution signature", "high", "T1059", suspicious_process
    )


def r8_malware_outbound_beacon(events):
    out = []
    recent = {}
    for event in sorted(events, key=lambda e: e["@timestamp"]):
        key = (event["host"], event.get("process_id") or event.get("process_name"))
        if not key[1]:
            continue
        if suspicious_process(event):
            recent[key] = event
        elif event["event_type"] == "network_connection" and key in recent:
            prior = recent[key]
            if event["@timestamp"] - prior["@timestamp"] <= timedelta(minutes=5):
                out.append(
                    alert(
                        "R8",
                        "Network connection after suspicious process",
                        "high",
                        "T1071",
                        [prior, event],
                    )
                )
    return out


def r9_odd_hour_logon(events):
    out = []
    history = defaultdict(deque)
    for event in sorted(events, key=lambda e: e["@timestamp"]):
        if event["event_type"] != "logon" or event.get("status") != "success":
            continue
        key = (event["host"], event.get("user"))
        previous = history[key]
        while previous and previous[0]["@timestamp"] < event["@timestamp"] - timedelta(days=7):
            previous.popleft()
        # Use only earlier days so a current burst cannot create its own baseline.
        baseline = [e for e in previous if e["@timestamp"].date() < event["@timestamp"].date()]
        if (
            1 <= event["@timestamp"].hour <= 4
            and len(baseline) >= 20
            and sum(1 <= e["@timestamp"].hour <= 4 for e in baseline) / len(baseline) < 0.05
        ):
            out.append(
                alert(
                    "R9", "Night login outside observed baseline (UTC)", "medium", "T1078", [event]
                )
            )
        previous.append(event)
    return out


def r10_log_clearing(events):
    return singles(
        events,
        "R10",
        "Security log cleared",
        "high",
        "T1070",
        lambda e: (
            str(e.get("event_code")) == "1102"
            or bool(
                re.search(
                    r"\bwevtutil(?:\.exe)?\s+cl\s+security\b|\bshred\b.*?/var/log/(?:auth|secure)",
                    command(e),
                )
            )
        ),
    )


ALL_RULES = [
    r1_windows_brute_force,
    r2_linux_ssh_brute_force,
    r3_brute_force_then_success,
    r4_windows_admin_group_add,
    r5_windows_token_manipulation,
    r6_linux_privesc,
    r7_known_malware_process,
    r8_malware_outbound_beacon,
    r9_odd_hour_logon,
    r10_log_clearing,
]
