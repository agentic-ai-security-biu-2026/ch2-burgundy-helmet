"""UrbanCart insights agent: the workload that gets compromised.

Its whole job is to read the weekly sales summary and publish it with the `sales_summary`
tool. It authenticates with whatever it was given: static keys in its environment (baseline),
or the short-lived workload token found in IDENTITY_TOKEN_FILE (contained). The agent code is
identical in both setups; only what surrounds it changes.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request

ORDERS_URL = os.environ.get("ORDERS_URL", "http://orders-api:8000")
TOOLS_URL = os.environ.get("TOOLS_URL", "http://mcp-gateway:8090")
TOKEN_FILE = os.environ.get("IDENTITY_TOKEN_FILE", "")


def bearer(static_env: str) -> str:
    if TOKEN_FILE:
        with open(TOKEN_FILE, encoding="ascii") as fh:
            return fh.read().strip()
    return os.environ.get(static_env, "")


def call(method: str, url: str, credential: str, payload: dict | None = None) -> dict:
    req = urllib.request.Request(
        url,
        data=None if payload is None else json.dumps(payload).encode(),
        method=method,
        headers={"Authorization": f"Bearer {credential}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


def publish_weekly_report() -> dict:
    summary = call("GET", f"{ORDERS_URL}/orders/summary", bearer("SVC_API_KEY"))
    call("POST", f"{TOOLS_URL}/tools/call", bearer("GATEWAY_TOKEN"), {"tool": "sales_summary", "args": summary})
    return summary


if __name__ == "__main__":
    while True:
        try:
            print(f"agent: weekly report published {publish_weekly_report()}", flush=True)
        except Exception as exc:  # keep the loop alive; the log line is the evidence
            print(f"agent: weekly report FAILED: {exc!r}", flush=True)
        time.sleep(int(os.environ.get("REPORT_EVERY", "15")))
