"""Replay sanitized Winlogbeat-shaped fixtures. This is not a live Windows test."""

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]


def windows_events(now=None):
    now = now or datetime.now(timezone.utc) - timedelta(seconds=30)
    run_id = uuid.uuid4().hex[:8]
    events = []
    base = {"host": {"name": f"windows-fixture-{run_id}"}, "winlog": {"channel": "Security"}}
    for index in range(5):
        events.append(
            {
                **base,
                "winlog": {
                    "channel": "Security",
                    "event_id": 4625,
                    "event_data": {"TargetUserName": "lab-user", "IpAddress": "192.0.2.50"},
                },
                "message": "Fixture: failed logon",
            }
        )
    events.append(
        {
            **base,
            "winlog": {
                "channel": "Security",
                "event_id": 4624,
                "event_data": {"TargetUserName": "lab-user", "IpAddress": "192.0.2.50"},
            },
            "message": "Fixture: successful logon",
        }
    )
    events.append(
        {
            **base,
            "winlog": {
                "channel": "Security",
                "event_id": 4732,
                "event_data": {"TargetUserName": "lab-user", "TargetSid": "S-1-5-32-544"},
            },
            "message": "Fixture: administrator group membership change",
        }
    )
    for code in (1, 3):
        events.append(
            {
                **base,
                "winlog": {
                    "channel": "Microsoft-Windows-Sysmon/Operational",
                    "event_id": code,
                    "event_data": {
                        "User": "lab-user",
                        "Image": "mimikatz.exe",
                        "ProcessGuid": "fixture-process",
                        "CommandLine": "mimikatz.exe",
                        "DestinationIp": "198.51.100.20",
                    },
                },
                "message": f"Fixture: Sysmon event {code}",
            }
        )
    for index, event in enumerate(events):
        event["@timestamp"] = (now + timedelta(seconds=index)).isoformat()
        event["event_id"] = f"windows-fixture-{run_id}-{index}"
    return events


def main():
    events = windows_events()
    output = ROOT / "artifacts/siem/windows-replay.ndjson"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("".join(json.dumps(event) + "\n" for event in events))
    for event in events:
        response = requests.post("http://localhost:18081", json=event, timeout=15)
        response.raise_for_status()
    print(f"Replayed {len(events)} Windows-format fixtures through Logstash")


if __name__ == "__main__":
    main()
