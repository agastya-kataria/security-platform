"""Wait for application readiness; Compose handles ELK health dependencies."""

import time

import requests


def wait_for(url, timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            response = requests.get(url, timeout=5)
            if response.ok:
                return response
        except requests.RequestException:
            pass
        time.sleep(2)
    raise TimeoutError(f"Service did not become ready: {url}")


if __name__ == "__main__":
    for address in (
        "http://localhost:5001/health",
        "http://localhost:5002/health",
        "http://localhost:5601/api/status",
    ):
        wait_for(address)
        print(f"Ready: {address}", flush=True)
