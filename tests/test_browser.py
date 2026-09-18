"""Load the actual extension in Chromium against an isolated scoring stub."""

import json
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.browser


def test_extension_navigation_outage_and_late_results(tmp_path):
    state = {"offline": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"<!doctype html><title>Local browser fixture</title><h1>Local browser fixture</h1>"
            )

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if "slow" in body["url"]:
                time.sleep(1)
            self.send_response(503 if state["offline"] else 200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            probability = 0.97 if "suspicious" in body["url"] else 0.05
            self.wfile.write(
                json.dumps(
                    {
                        "url": body["url"],
                        "prediction": "phishing" if probability > 0.5 else "legitimate",
                        "phishing_probability": probability,
                    }
                ).encode()
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    extension = tmp_path / "extension"
    shutil.copytree(ROOT / "2-phishing-ml/browser-extension", extension)
    # Only redirect the API origin in the test copy; application behavior is unchanged.
    background = extension / "background.js"
    background.write_text(background.read_text().replace("http://localhost:5001", base))
    manifest = json.loads((extension / "manifest.json").read_text())
    manifest["host_permissions"] = [base + "/*"]
    (extension / "manifest.json").write_text(json.dumps(manifest))
    try:
        with sync_playwright() as playwright:
            context = playwright.chromium.launch_persistent_context(
                str(tmp_path / "profile"),
                channel="chromium",
                headless=True,
                args=[f"--disable-extensions-except={extension}", f"--load-extension={extension}"],
            )
            worker = (
                context.service_workers[0]
                if context.service_workers
                else context.wait_for_event("serviceworker")
            )
            page = context.new_page()
            page.goto(base + "/suspicious")
            expect(page.locator("#__phishguard_warning")).to_be_attached(timeout=15000)
            page.goto(base + "/benign")
            expect(page.locator("#__phishguard_warning")).not_to_be_attached()
            page.goto(base + "/slow-suspicious")
            page.goto(base + "/benign-again")
            page.wait_for_timeout(1600)
            expect(page.locator("#__phishguard_warning")).not_to_be_attached()
            records = worker.evaluate("chrome.storage.session.get(null)")
            assert any(
                v.get("url", "").endswith("/benign-again") and v.get("phishing_probability") == 0.05
                for v in records.values()
            )
            state["offline"] = True
            page.goto(base + "/unavailable")
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                records = worker.evaluate("chrome.storage.session.get(null)")
                if any(
                    v.get("error") and v.get("url", "").endswith("/unavailable")
                    for v in records.values()
                ):
                    break
                page.wait_for_timeout(100)
            else:
                pytest.fail("API outage was not exposed to the extension UI")
            expect(page.locator("#__phishguard_warning")).not_to_be_attached()
            context.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
