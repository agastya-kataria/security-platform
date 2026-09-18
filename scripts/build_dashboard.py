"""Maintain the checked-in, importable classic Kibana dashboard without UI exports."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build():
    objects = []
    panels = []
    for kind in ("events", "alerts"):
        objects.append(
            {
                "type": "index-pattern",
                "id": f"security-{kind}",
                "attributes": {
                    "title": "security-events-*" if kind == "events" else "security-alerts",
                    "timeFieldName": "@timestamp",
                },
                "references": [],
            }
        )

    def visualization(
        key, title, kind, chart, aggregations, x, y, width=24, height=14, params=None
    ):
        identity = f"security-{key}"
        objects.append(
            {
                "type": "visualization",
                "id": identity,
                "attributes": {
                    "title": title,
                    "visState": json.dumps(
                        {
                            "title": title,
                            "type": chart,
                            "params": params
                            or {"addLegend": True, "addTooltip": True, "legendPosition": "right"},
                            "aggs": aggregations,
                        }
                    ),
                    "uiStateJSON": "{}",
                    "version": 1,
                    "kibanaSavedObjectMeta": {
                        "searchSourceJSON": json.dumps(
                            {
                                "query": {"query": "", "language": "kuery"},
                                "filter": [],
                                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                            }
                        )
                    },
                },
                "references": [
                    {
                        "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern",
                        "id": f"security-{kind}",
                    }
                ],
            }
        )
        panels.append(
            {
                "panelIndex": str(len(panels) + 1),
                "type": "visualization",
                "panelRefName": identity,
                "embeddableConfig": {},
                "gridData": {"x": x, "y": y, "w": width, "h": height, "i": str(len(panels) + 1)},
            }
        )

    count = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}

    def terms(field):
        return {
            "id": "2",
            "enabled": True,
            "type": "terms",
            "schema": "segment",
            "params": {"field": field, "size": 10, "order": "desc", "orderBy": "1"},
        }

    visualization(
        "timeline",
        "Collected events",
        "events",
        "histogram",
        [
            count,
            {
                "id": "2",
                "enabled": True,
                "type": "date_histogram",
                "schema": "segment",
                "params": {"field": "@timestamp", "interval": "auto", "min_doc_count": 1},
            },
        ],
        0,
        0,
    )
    visualization(
        "rules", "Alerts by rule", "alerts", "histogram", [count, terms("rule_id")], 24, 0
    )
    visualization("severity", "Alert severity", "alerts", "pie", [count, terms("severity")], 0, 14)
    visualization(
        "hosts",
        "Alerts by host",
        "alerts",
        "table",
        [count, {**terms("host"), "schema": "bucket"}],
        24,
        14,
    )
    visualization(
        "systems", "Windows and Linux event volume", "events", "pie", [count, terms("os")], 0, 28
    )
    visualization(
        "techniques",
        "ATT&CK techniques",
        "alerts",
        "table",
        [count, {**terms("mitre_technique"), "schema": "bucket"}],
        24,
        28,
    )
    objects.append(
        {
            "type": "dashboard",
            "id": "security-overview",
            "attributes": {
                "title": "Security overview",
                "description": "Use Add filter for host, severity, or rule_id. Rule filters apply to alerts.",
                "panelsJSON": json.dumps(panels),
                "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
                "version": 1,
                "timeRestore": True,
                "timeFrom": "now-24h",
                "timeTo": "now",
                "refreshInterval": {"pause": False, "value": 15000},
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": json.dumps(
                        {"query": {"query": "", "language": "kuery"}, "filter": []}
                    )
                },
            },
            "references": [
                {"name": p["panelRefName"], "type": "visualization", "id": p["panelRefName"]}
                for p in panels
            ],
        }
    )
    path = ROOT / "1-siem-elk/kibana/dashboards/security-overview.ndjson"
    path.write_text("".join(json.dumps(obj) + "\n" for obj in objects))


if __name__ == "__main__":
    build()
