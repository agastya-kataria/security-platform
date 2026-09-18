"""Poll indexed events and persist progress only after alerts and reports succeed."""

import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from engine import detect

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "incident-reports"))
from report_generator import generate_report

LOG = logging.getLogger("detector")


class Elastic:
    def __init__(self, url):
        self.url = url.rstrip("/")
        self.session = requests.Session()

    def search(self, index, query, sort):
        after = None
        while True:
            body = {"size": 1000, "query": query, "sort": sort}
            if after:
                body["search_after"] = after
            response = self.session.post(
                f"{self.url}/{index}/_search?ignore_unavailable=true&allow_no_indices=true",
                json=body,
                timeout=30,
            )
            response.raise_for_status()
            hits = response.json()["hits"]["hits"]
            if not hits:
                return
            yield from (h["_source"] for h in hits)
            after = hits[-1]["sort"]

    def index_alerts(self, alerts):
        if not alerts:
            return
        for offset in range(0, len(alerts), 500):
            payload = "".join(
                json.dumps({"index": {"_index": "security-alerts", "_id": a["alert_id"]}})
                + "\n"
                + json.dumps(a)
                + "\n"
                for a in alerts[offset : offset + 500]
            )
            response = self.session.post(
                f"{self.url}/_bulk?refresh=wait_for",
                data=payload,
                headers={"Content-Type": "application/x-ndjson"},
                timeout=60,
            )
            response.raise_for_status()
            if response.json().get("errors"):
                raise RuntimeError(
                    "Elasticsearch rejected one or more alerts; progress not advanced"
                )


def run_once(client, directory, now=None):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    state_path = directory / "worker-state.json"
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    # Leave a small indexing delay and replay the boundary on the next poll.
    upper = (now or datetime.now(timezone.utc)) - timedelta(seconds=3)
    lower = upper - timedelta(days=7)
    query = {
        "bool": {
            "filter": [
                {"range": {"@timestamp": {"gte": lower.isoformat(), "lte": upper.isoformat()}}},
                {"range": {"ingested_at": {"lte": upper.isoformat()}}},
            ]
        }
    }
    events = list(client.search("security-events-*", query, ["ingested_at", "event_id"]))
    cursor = state.get("cursor", "")
    changed = [e for e in events if e.get("ingested_at", "") >= cursor]
    if cursor and not changed:
        return {"events": len(events), "alerts": 0}
    valid = []
    for event in events:
        try:
            from engine import normalize

            normalize(event)
            valid.append(event)
        except (ValueError, TypeError):
            LOG.warning("Skipping malformed indexed event %s", event.get("event_id"))
    alerts = detect(valid)
    # Historical replay uses the CLI; the live worker alerts on the last 15 minutes.
    recent = [
        a for a in alerts if datetime.fromisoformat(a["last_seen"]) >= upper - timedelta(minutes=15)
    ]
    client.index_alerts(recent)
    report_alerts = list(
        client.search(
            "security-alerts",
            {"range": {"@timestamp": {"gte": lower.isoformat()}}},
            ["@timestamp", "alert_id"],
        )
    )
    temporary_report = directory / "incident-report.tmp"
    generate_report(report_alerts, temporary_report)
    temporary_report.replace(directory / "incident-report.md")
    next_state = {
        "cursor": upper.isoformat(),
        "last_success": upper.isoformat(),
        "events_evaluated": len(valid),
        "alerts_in_report": len(report_alerts),
    }
    temporary_state = directory / "worker-state.tmp"
    temporary_state.write_text(json.dumps(next_state, indent=2) + "\n")
    temporary_state.replace(state_path)
    return {"events": len(valid), "alerts": len(recent)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--state-dir", default="artifacts/siem")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    client = Elastic(os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200"))
    while True:
        try:
            LOG.info("%s", run_once(client, args.state_dir))
        except Exception:
            LOG.exception("Detection cycle failed; checkpoint retained")
            if args.once:
                raise
        if args.once:
            break
        time.sleep(args.interval)
