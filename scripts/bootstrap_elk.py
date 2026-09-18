"""Install mappings and a portable dashboard after Elasticsearch/Kibana are ready."""

import json
import os
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]


def main():
    elastic = os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200")
    kibana = os.environ.get("KIBANA_URL", "http://localhost:5601")
    for name in ("security-events", "security-alerts"):
        path = ROOT / "1-siem-elk/elasticsearch/templates" / f"{name}-template.json"
        response = requests.put(
            f"{elastic}/_index_template/{name}", json=json.loads(path.read_text()), timeout=30
        )
        response.raise_for_status()
    # Create the alert index before the first zero-alert reporting cycle.
    response = requests.put(f"{elastic}/security-alerts", timeout=30)
    if (
        response.status_code != 400
        or response.json().get("error", {}).get("type") != "resource_already_exists_exception"
    ):
        response.raise_for_status()
    dashboard = ROOT / "1-siem-elk/kibana/dashboards/security-overview.ndjson"
    with dashboard.open("rb") as source:
        response = requests.post(
            f"{kibana}/api/saved_objects/_import?overwrite=true",
            headers={"kbn-xsrf": "bootstrap"},
            files={"file": (dashboard.name, source)},
            timeout=60,
        )
    response.raise_for_status()
    result = response.json()
    if not result.get("success"):
        raise RuntimeError(f"Kibana import failed: {result}")
    print(f"Imported {result['successCount']} saved objects", flush=True)


if __name__ == "__main__":
    main()
