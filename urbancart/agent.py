"""UrbanCart insights agent: the workload that gets compromised.

Its whole job is the weekly sales report, in three calls: read the sales summary, have the LLM
word it (through the tool gateway, which holds the provider key), and publish it with the
`sales_summary` tool. It authenticates with whatever it was given: static keys in its
environment (baseline), or the short-lived workload token found in IDENTITY_TOKEN_FILE
(contained). The agent code is identical in both setups; only what surrounds it changes.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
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


def word(summary: dict) -> str:
    """The LLM writes the sentence. Offline (no provider key configured anywhere) the gateway
    answers 503 llm_not_configured after accepting the caller; the report then carries the plain
    numbers. Any other failure, such as a refused credential, fails the report."""
    prompt = f"In one sentence for managers, summarise this week's sales: {json.dumps(summary)}"
    try:
        reply = call("POST", f"{TOOLS_URL}/v1/chat/completions", bearer("GATEWAY_TOKEN"),
                     {"messages": [{"role": "user", "content": prompt}], "max_tokens": 80})
        return reply["choices"][0]["message"]["content"]
    except urllib.error.HTTPError as err:
        if err.code == 503 and b"llm_not_configured" in err.read():
            return f"{summary['orders']} orders, {summary['revenue_ils']} ILS (LLM offline)"
        raise


def publish_weekly_report() -> dict:
    summary = call("GET", f"{ORDERS_URL}/orders/summary", bearer("SVC_API_KEY"))
    report = {**summary, "text": word(summary)}
    call("POST", f"{TOOLS_URL}/tools/call", bearer("GATEWAY_TOKEN"), {"tool": "sales_summary", "args": report})
    return report


if __name__ == "__main__":
    while True:
        try:
            print(f"agent: weekly report published {publish_weekly_report()}", flush=True)
        except Exception as exc:  # keep the loop alive; the log line is the evidence
            print(f"agent: weekly report FAILED: {exc!r}", flush=True)
        time.sleep(int(os.environ.get("REPORT_EVERY", "15")))
