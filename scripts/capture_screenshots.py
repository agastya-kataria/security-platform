"""Capture actual running dashboards; does not synthesize UI or populate metrics."""

import json
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def main():
    output = ROOT / "docs/evidence"
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 1050}, device_scale_factor=1)
        page.goto("http://localhost:5002/", wait_until="networkidle")
        page.set_viewport_size({"width": 1440, "height": 720})
        page.screenshot(path=str(output / "phishguard-overview.png"), full_page=True)
        page.set_viewport_size({"width": 1440, "height": 1050})
        page.goto(
            "http://localhost:5601/app/dashboards#/view/security-overview",
            wait_until="domcontentloaded",
        )
        page.get_by_text("Collected events", exact=True).first.wait_for(timeout=90000)
        page.wait_for_timeout(5000)
        dismiss = page.get_by_role("button", name="Dismiss", exact=True)
        if dismiss.count():
            dismiss.click()
        query = page.locator('[data-test-subj="queryInput"]')
        query.fill('host: "no-such-lab-host" and severity: high and rule_id: R7')
        query.press("Enter")
        page.get_by_text("No results found", exact=False).first.wait_for(timeout=30000)
        evidence = json.loads((ROOT / "artifacts/verification/stack.json").read_text())
        host = evidence["fixture_host"]
        query.fill(f'host: "{host}" and severity: high and rule_id: R7')
        query.press("Enter")
        page.get_by_role("cell", name=host, exact=True).wait_for(timeout=30000)
        query.fill("")
        query.press("Enter")
        page.wait_for_timeout(5000)
        page.screenshot(path=str(output / "kibana-overview.png"), full_page=True)
        (output / "browser-dashboard.json").write_text(
            json.dumps(
                {
                    "engine": "Playwright Chromium",
                    "dashboard": "security-overview",
                    "negative_filter_empty": True,
                    "positive_host_severity_rule_filter": True,
                    "fixture_host": host,
                },
                indent=2,
            )
            + "\n"
        )
        print("Captured dashboards; positive and negative KQL filters verified")
        browser.close()


if __name__ == "__main__":
    main()
