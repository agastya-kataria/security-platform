"""Capture actual running dashboards; does not synthesize UI or populate metrics."""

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
        page.screenshot(path=str(output / "phishguard-overview.png"), full_page=True)
        page.goto(
            "http://localhost:5601/app/dashboards#/view/security-overview",
            wait_until="domcontentloaded",
        )
        page.get_by_text("Collected events", exact=True).wait_for(timeout=90000)
        page.wait_for_timeout(5000)
        dismiss = page.get_by_role("button", name="Dismiss", exact=True)
        if dismiss.count():
            dismiss.click()
        query = page.locator('[data-test-subj="queryInput"]')
        query.fill('host: "no-such-lab-host" and severity: high and rule_id: R7')
        query.press("Enter")
        page.get_by_text("No results found", exact=False).first.wait_for(timeout=30000)
        query.fill("")
        query.press("Enter")
        page.wait_for_timeout(5000)
        page.screenshot(path=str(output / "kibana-overview.png"), full_page=True)
        print(page.locator("body").inner_text()[-7000:])
        browser.close()


if __name__ == "__main__":
    main()
