#!/usr/bin/env python3
"""
Turns detection-rules/alerts.ndjson into a Markdown incident report,
grouped by severity, with MITRE ATT&CK mapping and recommended actions.

Usage:
    python3 report_generator.py --alerts ../detection-rules/alerts.ndjson --out incident_report.md
"""

import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone

RECOMMENDATIONS = {
    "R1": "Block source IP at perimeter firewall; enforce account lockout policy; enable MFA.",
    "R2": "Block source IP; disable password auth for SSH (key-only); review fail2ban config.",
    "R3": "Force password reset for affected account; review session activity; isolate host.",
    "R4": "Revert unauthorized group membership change; audit who made the change; require change-ticket for admin group edits.",
    "R5": "Isolate host immediately; investigate for SYSTEM-level compromise; rotate credentials.",
    "R6": "Review sudoers config and SUID binaries; isolate host; audit recent root actions.",
    "R7": "Isolate host; run full AV/EDR scan; capture memory image for forensics.",
    "R8": "Block destination IP at firewall/proxy; isolate host; hunt for lateral movement.",
    "R9": "Verify with account owner; if unauthorized, force password reset and enable MFA.",
    "R10": "Treat as anti-forensics / active intrusion; escalate to IR team immediately; preserve remaining logs.",
}


def load_alerts(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def generate_report(alerts, out_path):
    by_severity = defaultdict(list)
    for a in alerts:
        by_severity[a["severity"]].append(a)

    sev_order = ["critical", "high", "medium", "low", "info"]
    lines = []
    lines.append("# Security Incident Report")
    lines.append(f"**Generated:** {datetime.now(timezone.utc).isoformat()}  ")
    lines.append(f"**Total alerts:** {len(alerts)}\n")

    lines.append("## Summary by severity\n")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in sev_order:
        if by_severity[sev]:
            lines.append(f"| {sev} | {len(by_severity[sev])} |")
    lines.append("")

    rule_counts = defaultdict(int)
    for a in alerts:
        rule_counts[a["rule_name"]] += 1
    lines.append("## Alerts by rule\n")
    lines.append("| Rule | Count |")
    lines.append("|---|---|")
    for rule, cnt in sorted(rule_counts.items(), key=lambda x: -x[1]):
        lines.append(f"| {rule} | {cnt} |")
    lines.append("")

    for sev in sev_order:
        if not by_severity[sev]:
            continue
        lines.append(f"## {sev.upper()} severity findings\n")
        for a in by_severity[sev][:25]:  # cap per section for readability
            lines.append(f"### {a['rule_name']} ({a['rule_id']})")
            lines.append(f"- **Host:** {a.get('host')}  ")
            lines.append(f"- **User:** {a.get('user')}  ")
            lines.append(f"- **Source IP:** {a.get('source_ip')}  ")
            lines.append(f"- **MITRE ATT&CK:** {a.get('mitre_technique')}  ")
            lines.append(
                f"- **Window:** {a.get('first_seen')} → {a.get('last_seen')} ({a.get('event_count')} events)  "
            )
            lines.append(f"- **Evidence:** {a.get('sample_message')}  ")
            lines.append(
                f"- **Recommended action:** {RECOMMENDATIONS.get(a['rule_id'], 'Investigate manually.')}  "
            )
            lines.append("")
        if len(by_severity[sev]) > 25:
            lines.append(
                f"...and {len(by_severity[sev]) - 25} more {sev} alerts (see alerts.ndjson).\n"
            )

    with open(out_path, "w") as f:
        f.write("\n".join(lines))
    print(f"Report written to {out_path} ({len(alerts)} alerts summarized)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", default="../detection-rules/alerts.ndjson")
    ap.add_argument("--out", default="incident_report.md")
    args = ap.parse_args()
    generate_report(load_alerts(args.alerts), args.out)
