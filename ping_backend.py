"""
Optional 5-minute keep-alive pinger for Render Blockchain Backend.
"""

import datetime
import os
import time
import urllib.request

TARGET_URL = os.getenv(
    "RENDER_BACKEND_URL",
    "https://growhaz-blockchain-backend.onrender.com",
).rstrip("/") + "/api/health"
INTERVAL_SECONDS = 300  # 5 minutes


def ping_once() -> bool:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        req = urllib.request.Request(
            TARGET_URL,
            headers={"User-Agent": "GrowHazRenderKeepAlive/1.0"},
        )
        with urllib.request.urlopen(req, timeout=25) as response:
            print(f"[{now}] [OK {response.status}] {response.read().decode('utf-8', 'replace')[:180]}")
            return True
    except Exception as exc:
        print(f"[{now}] [WARN] Ping failed: {exc}")
        return False


def main() -> None:
    print(f"Pinging {TARGET_URL} every {INTERVAL_SECONDS}s...")
    ping_once()
    while True:
        time.sleep(INTERVAL_SECONDS)
        ping_once()


if __name__ == "__main__":
    main()
