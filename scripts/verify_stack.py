"""Exercise the running lab using real HTTP, Elasticsearch, and Mailpit delivery."""

import json
import re
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import requests
from replay_windows import windows_events
from wait_ready import wait_for

ROOT = Path(__file__).resolve().parents[1]


def eventually(check, description, timeout=150):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(2)
    raise AssertionError(f"Timed out: {description}")


def search(index, query):
    response = requests.post(
        f"http://localhost:9200/{index}/_search?ignore_unavailable=true",
        json={"query": query, "size": 1000},
        timeout=15,
    )
    response.raise_for_status()
    return response.json()["hits"]["hits"]


def main():
    for url in (
        "http://localhost:5001/health",
        "http://localhost:5002/health",
        "http://localhost:5601/api/status",
    ):
        wait_for(url)
    replay = windows_events()
    fixture_host = replay[0]["host"]["name"]
    for event in replay:
        requests.post("http://localhost:18081", json=event, timeout=15).raise_for_status()
    eventually(
        lambda: search("security-alerts", {"term": {"host": fixture_host}}),
        "Windows fixture alerts",
    )
    expected = {"R1", "R3", "R4", "R7", "R8"}
    eventually(
        lambda: (
            expected
            <= {
                h["_source"]["rule_id"]
                for h in search("security-alerts", {"term": {"host": fixture_host}})
            }
        ),
        "all Windows fixture rule categories",
    )
    participant = "lab" + uuid.uuid4().hex[:8]
    exercise = (ROOT / "1-siem-elk/lab/exercise.sh").read_text()
    subprocess.run(
        ["docker", "compose", "exec", "-T", "linux-lab", "sh", "-s", "--", participant],
        input=exercise,
        text=True,
        check=True,
        capture_output=True,
    )
    linux_query = {
        "bool": {
            "filter": [
                {"term": {"os": "linux"}},
                {"term": {"user": participant}},
                {"term": {"event_type": "logon"}},
            ]
        }
    }
    eventually(
        lambda: len(search("security-events-*", linux_query)) >= 7,
        "six failed and one successful Linux authentication",
    )
    linux = search("security-events-*", linux_query)
    linux_alert_query = {
        "bool": {"filter": [{"terms": {"rule_id": ["R2", "R3"]}}, {"term": {"user": participant}}]}
    }
    eventually(
        lambda: (
            {hit["_source"]["rule_id"] for hit in search("security-alerts", linux_alert_query)}
            == {"R2", "R3"}
        ),
        "Linux brute force followed by successful authentication",
    )
    linux_alerts = search("security-alerts", linux_alert_query)
    assert all("original" in hit["_source"] for hit in linux)
    assert (ROOT / "artifacts/siem/incident-report.md").exists()
    dashboard = requests.get(
        "http://localhost:5601/api/saved_objects/dashboard/security-overview", timeout=15
    )
    dashboard.raise_for_status()
    assert len(json.loads(dashboard.json()["attributes"]["panelsJSON"])) == 6

    # Restarting the worker must not create another identity for existing evidence.
    run_query = {
        "bool": {
            "should": [{"term": {"host": fixture_host}}, {"term": {"user": participant}}],
            "minimum_should_match": 1,
        }
    }
    before = {h["_id"] for h in search("security-alerts", run_query)}
    subprocess.run(
        ["docker", "compose", "restart", "detector"], cwd=ROOT, check=True, capture_output=True
    )
    time.sleep(18)
    after = {h["_id"] for h in search("security-alerts", run_query)}
    assert before == after, "Worker restart duplicated or lost alerts"

    session = requests.Session()
    base = "http://localhost:5002"

    def csrf(path):
        response = session.get(base + path, timeout=10)
        response.raise_for_status()
        return re.search(r'name="csrf_token" value="([^"]+)"', response.text).group(1)

    campaign_name = "Acceptance exercise " + uuid.uuid4().hex[:8]
    form = [
        ("csrf_token", csrf("/campaigns")),
        ("name", campaign_name),
        ("template_id", "1"),
        ("recipients", "1"),
        ("recipients", "2"),
    ]
    response = session.post(base + "/campaigns/new", data=form, timeout=10)
    response.raise_for_status()
    path = "/" + response.url.split("/", 3)[3]
    identity = int(path.rsplit("/", 1)[-1])
    session.post(
        base + path + "/launch", data={"csrf_token": csrf(path)}, timeout=20
    ).raise_for_status()
    messages = requests.get("http://localhost:8025/api/v1/messages", timeout=10).json()["messages"]
    # Find this campaign's unique tracking tokens from the two newest exercise messages.
    assert len(messages) >= 2
    tokens = set()
    for message in messages[:2]:
        content = requests.get(
            f"http://localhost:8025/api/v1/message/{message['ID']}", timeout=10
        ).json()
        tokens.update(re.findall(r"/track/click/([A-Za-z0-9_-]+)", content.get("Text", "")))
    assert len(tokens) == 2, "Expected two distinct delivered recipient tokens"
    token = sorted(tokens)[0]
    for _ in range(2):
        session.get(base + f"/track/open/{token}.gif", timeout=10).raise_for_status()
        session.get(base + f"/track/click/{token}", timeout=10).raise_for_status()
        session.post(
            base + f"/landing/{token}/submit",
            data={"csrf_token": csrf(f"/landing/{token}"), "simulate": "yes"},
            timeout=10,
        ).raise_for_status()
    reported_token = sorted(tokens)[1]
    session.post(
        base + f"/report-phishing/{reported_token}",
        data={"csrf_token": csrf(f"/report-phishing/{reported_token}")},
        timeout=10,
    ).raise_for_status()
    session.post(
        base + path + "/complete", data={"csrf_token": csrf(path)}, timeout=10
    ).raise_for_status()
    report = session.get(base + f"/report/{identity}", timeout=10)
    report.raise_for_status()
    assert "| clicked | 1 | 50.0% |" in report.text
    assert "| submitted | 1 | 50.0% |" in report.text
    assert "| reported | 1 | 50.0% |" in report.text
    for endpoint, body in [
        ("url", {"url": "https://example.com"}),
        (
            "email",
            {
                "sender": "Lab <sender@example.test>",
                "recipients": ["reader@example.test"],
                "subject": "Review",
                "body": "Please review the lab report.",
            },
        ),
    ]:
        prediction = requests.post(
            f"http://localhost:5001/predict/{endpoint}", json=body, timeout=15
        )
        prediction.raise_for_status()
        assert 0 <= prediction.json()["phishing_probability"] <= 1
    result = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "windows_validation": "fixture replay",
        "fixture_host": fixture_host,
        "windows_rules": sorted(expected),
        "linux_validation": "sshd -> auth.log -> Filebeat -> Logstash",
        "linux_logon_events": len(linux),
        "linux_rules": sorted({hit["_source"]["rule_id"] for hit in linux_alerts}),
        "restart_alert_ids_unchanged": True,
        "campaign_id": identity,
        "campaign_mailpit_deliveries": 2,
        "campaign_unique_clicks": 1,
        "campaign_unique_submissions": 1,
        "campaign_unique_reports": 1,
        "dashboard_panels": 6,
        "prediction_endpoints": ["url", "email"],
    }
    output = ROOT / "artifacts/verification"
    output.mkdir(parents=True, exist_ok=True)
    (output / "stack.json").write_text(json.dumps(result, indent=2) + "\n")
    (output / "awareness-report.md").write_text(report.text)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
