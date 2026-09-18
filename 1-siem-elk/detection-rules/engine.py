"""Shared detector for normalized NDJSON and Elasticsearch documents."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from rules import ALL_RULES


def normalize(event):
    if not isinstance(event, dict):
        raise ValueError("event must be an object")
    row = dict(event)
    for key in ("@timestamp", "host", "os", "event_type"):
        if not isinstance(row.get(key), str) or not row[key]:
            raise ValueError(f"missing or invalid {key}")
    if row["os"] not in {"windows", "linux"}:
        raise ValueError("os must be windows or linux")
    timestamp = datetime.fromisoformat(row["@timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    row.setdefault(
        "event_id", hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
    )
    row["@timestamp"] = timestamp.astimezone(timezone.utc)
    for key in ("user", "source_ip", "process_name", "command_line", "message", "status"):
        row[key] = str(row.get(key) or "")
    return row


def detect(events):
    rows = sorted((normalize(e) for e in events), key=lambda e: e["@timestamp"])
    return [item for rule in ALL_RULES for item in rule(rows)]


def load_events(path):
    rows = []
    with Path(path).open() as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                normalize(row)
                rows.append(row)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return rows


def run(events_path, out_path):
    events = load_events(events_path)
    alerts = detect(events)
    output = Path(out_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("".join(json.dumps(a) + "\n" for a in alerts))
    print(f"{len(events)} events -> {len(alerts)} alerts: {output}")
    return alerts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True)
    parser.add_argument("--out", default="artifacts/siem/alerts.ndjson")
    args = parser.parse_args()
    run(args.events, args.out)
