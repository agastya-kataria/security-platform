#!/usr/bin/env python3
"""
Runs all 10 detection rules against an NDJSON event log and writes alerts.ndjson.

Usage:
    python3 engine.py --events ../log-generator/events.ndjson --out alerts.ndjson
"""
import argparse
import json
import pandas as pd
from rules import ALL_RULES

def load_events(path):
    rows = []
    with open(path) as f:
        for line in f:
            rows.append(json.loads(line))
    df = pd.DataFrame(rows)
    df["@timestamp"] = pd.to_datetime(df["@timestamp"])
    return df

def run(events_path, out_path):
    df = load_events(events_path)
    print(f"Loaded {len(df)} events")

    all_alerts = []
    for rule_fn in ALL_RULES:
        alerts = rule_fn(df)
        print(f"  {rule_fn.__name__:35s} -> {len(alerts)} alert(s)")
        all_alerts.extend(alerts)

    with open(out_path, "w") as f:
        for a in all_alerts:
            a = dict(a)
            a["first_seen"] = str(a["first_seen"])
            a["last_seen"] = str(a["last_seen"])
            f.write(json.dumps(a, default=str) + "\n")

    print(f"\nTotal alerts: {len(all_alerts)} written to {out_path}")
    return all_alerts

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", default="../log-generator/events.ndjson")
    ap.add_argument("--out", default="alerts.ndjson")
    args = ap.parse_args()
    run(args.events, args.out)
