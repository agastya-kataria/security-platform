import json
from datetime import datetime, timedelta, timezone

import pytest
from conftest import load_module
from engine import detect, load_events

worker = load_module("siem_worker", "1-siem-elk/detection-rules/worker.py")
NOW = datetime(2026, 9, 17, 12, tzinfo=timezone.utc)


def event(seconds=0, **changes):
    return {
        "@timestamp": (NOW + timedelta(seconds=seconds)).isoformat(),
        "host": "test-host",
        "os": "windows",
        "event_type": "logon",
        "status": "failure",
        "source_ip": "192.0.2.4",
        "user": "test-user",
        **changes,
    }


def ids(rows):
    return [a["rule_id"] for a in detect(rows)]


def test_later_windows_and_linux_bursts():
    for os, rule in [("windows", "R1"), ("linux", "R2")]:
        rows = [event(s, os=os) for s in [0, 3600, 3601, 3602, 3603, 3604]]
        assert ids(rows).count(rule) == 1
        assert not ids([event(s, os=os) for s in [0, 301, 602, 903, 1204]])


def test_host_scoping_and_success_boundaries():
    fails = [event(i * 30) for i in range(5)]
    assert "R3" in ids([*fails, event(300, status="success")])
    assert "R3" not in ids([*fails, event(4 * 86400, status="success")])
    assert "R3" not in ids([*fails, event(300, status="success", host="other")])
    assert "R3" not in ids([event(-1, status="success"), *fails])
    assert "R1" not in ids([event(i, host=f"host-{i}") for i in range(5)])


def test_labels_are_not_evidence():
    assert not ids([event(event_type="other", event_category="privilege_escalation", os="linux")])
    assert "R6" in ids([event(os="linux", event_type="sudo_exec", command_line="sudo su -")])
    assert "R6" not in ids(
        [event(os="linux", event_type="sudo_exec", command_line="sudo systemctl status ssh")]
    )
    assert "R4" in ids(
        [event(event_code="4732", event_type="other", target_group_sid="S-1-5-32-544")]
    )
    assert "R4" not in ids(
        [event(event_code="4732", event_type="other", target_group_sid="S-1-5-32-545")]
    )


def test_process_network_correlation():
    process = event(event_type="process_creation", process_name="mimikatz.exe", process_id="42")
    network = event(
        2, event_type="network_connection", process_name="mimikatz.exe", process_id="42"
    )
    assert set(ids([process, network])) == {"R7", "R8"}
    assert "R8" not in ids([process, {**network, "host": "other"}])
    assert "R8" not in ids(
        [process, {**network, "@timestamp": (NOW + timedelta(hours=1)).isoformat()}]
    )
    assert not ids([event(event_type="network_connection", event_category="malware_execution")])


def test_night_baseline_only_uses_history():
    nighttime = datetime(2026, 9, 17, 2, tzinfo=timezone.utc)
    night = event(status="success", **{"@timestamp": nighttime.isoformat()})
    baseline = [
        event(
            i, status="success", **{"@timestamp": (NOW - timedelta(days=1, seconds=i)).isoformat()}
        )
        for i in range(20)
    ]
    assert "R9" in ids([*baseline, night])
    assert "R9" not in ids([night])
    assert "R9" not in ids([night, *[event(i, status="success") for i in range(30)]])


def test_ids_stable_and_malformed_input(tmp_path):
    rows = [event(i) for i in range(6)]
    assert detect(rows) == detect(list(reversed(rows)))
    assert detect([]) == []
    source = tmp_path / "events.ndjson"
    source.write_text(json.dumps(event()) + "\n{}\n")
    with pytest.raises(ValueError, match=":2:"):
        load_events(source)
    with pytest.raises(ValueError, match="timezone"):
        detect([event(**{"@timestamp": "2026-09-17T12:00:00"})])


class MemoryElastic:
    def __init__(self):
        self.events = [
            event(i, ingested_at=(NOW + timedelta(seconds=8)).isoformat()) for i in range(5)
        ]
        self.alerts = {}
        self.fail = False

    def search(self, index, query, sort):
        return iter(self.events if index == "security-events-*" else self.alerts.values())

    def index_alerts(self, alerts):
        if self.fail:
            raise RuntimeError("bulk rejected")
        self.alerts.update({a["alert_id"]: a for a in alerts})


def test_worker_restart_and_failed_checkpoint(tmp_path):
    elastic = MemoryElastic()
    run_time = NOW + timedelta(seconds=20)
    worker.run_once(elastic, tmp_path, run_time)
    original = (tmp_path / "worker-state.json").read_text()
    assert len(elastic.alerts) == 1
    # Replay the same events after restart; stable IDs replace, never duplicate.
    worker.run_once(elastic, tmp_path, run_time)
    assert len(elastic.alerts) == 1
    elastic.events[0]["ingested_at"] = (NOW + timedelta(seconds=25)).isoformat()
    elastic.fail = True
    with pytest.raises(RuntimeError):
        worker.run_once(elastic, tmp_path, NOW + timedelta(seconds=30))
    assert (tmp_path / "worker-state.json").read_text() == original
    assert "Total alerts:** 1" in (tmp_path / "incident-report.md").read_text()
