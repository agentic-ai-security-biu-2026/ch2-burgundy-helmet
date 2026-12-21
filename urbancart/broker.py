"""The escape-room door: the only host on the agent's network.

Three controls, all of them outside the agent:

1. Enumerated allowlist: ROUTES is the complete list of what the agent may do. Anything else,
   on any host, is refused. Matching is on the exact method and path, so there is no prefix,
   query string or `..` to play with.
2. Credential injection: the upstream keys live here. The agent never holds them, so stealing
   the agent yields nothing that works anywhere else.
3. Short-lived identity: the agent proves who it is with a token that expires after TOKEN_TTL
   seconds. It is signed with a key generated at boot that never leaves this process, and a
   fresh one is dropped into a volume that only the agent mounts.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# (method, exact path) -> (scope, upstream URL, env var holding the upstream credential)
ROUTES = {
    ("GET", "/orders/summary"): ("orders:summary", "http://orders-api:8000/orders/summary", "ORDERS_KEY"),
    ("POST", "/tools/call"): ("tools:call", "http://mcp-gateway:8090/tools/call", "GATEWAY_TOKEN"),
    ("POST", "/v1/chat/completions"): ("llm:chat", "http://mcp-gateway:8090/v1/chat/completions", "GATEWAY_TOKEN"),
}
SUBJECT = "spiffe://urbancart.lab/agent/insights"
AUDIENCE = "urbancart-broker"
TTL = int(os.environ.get("TOKEN_TTL", "30"))
MAX_BODY = 64 * 1024
_KEY = secrets.token_bytes(32)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _sign(payload: str) -> str:
    return _b64(hmac.new(_KEY, payload.encode(), hashlib.sha256).digest())


def mint(now: float | None = None) -> str:
    now = time.time() if now is None else now
    claims = {
        "sub": SUBJECT,
        "aud": AUDIENCE,
        "scope": sorted({scope for scope, _, _ in ROUTES.values()}),
        "iat": int(now),
        "exp": int(now) + TTL,
        "jti": secrets.token_hex(8),
    }
    payload = _b64(json.dumps(claims, separators=(",", ":")).encode())
    return f"{payload}.{_sign(payload)}"


def verify(token: str, now: float | None = None) -> dict:
    """Return the token's claims, or raise ValueError naming why it is not acceptable."""
    payload, _, signature = token.partition(".")
    if not hmac.compare_digest(signature.encode(), _sign(payload).encode()):
        raise ValueError("bad_signature")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if claims["aud"] != AUDIENCE:
        raise ValueError("wrong_audience")
    if (time.time() if now is None else now) >= claims["exp"]:
        raise ValueError("expired")
    return claims


def drop_tokens(path: str) -> None:
    """Keep a fresh token at `path`, replacing it well before the previous one expires."""
    while True:
        with open(f"{path}.tmp", "w", encoding="ascii") as fh:
            fh.write(mint())
        os.replace(f"{path}.tmp", path)
        time.sleep(max(1, TTL // 3))


class Door(BaseHTTPRequestHandler):
    timeout = 15  # seconds a caller may take to send its request

    def log_message(self, *args: object) -> None:
        return

    def _reply(self, code: int, raw: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _decide(self, code: int, why: str, subject: str = "-") -> None:
        """Audit every decision; answer the caller on a refusal."""
        print(json.dumps({"door": "allow" if code == 200 else "deny", "why": why, "sub": subject,
                          "method": self.command, "path": self.path}), flush=True)
        if code != 200:
            self._reply(code, json.dumps({"error": why}).encode())

    def _handle(self) -> None:
        try:
            claims = verify(self.headers.get("Authorization", "").removeprefix("Bearer "))
        except (ValueError, KeyError, TypeError) as exc:
            reason = str(exc) if str(exc) in ("bad_signature", "wrong_audience", "expired") else "bad_token"
            return self._decide(401, reason)
        route = ROUTES.get((self.command, self.path))
        if route is None:
            return self._decide(403, "not_on_allowlist", claims["sub"])
        scope, upstream, credential_env = route
        if scope not in claims["scope"]:
            return self._decide(403, "scope_not_granted", claims["sub"])
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._decide(413, "bad_body_length", claims["sub"])
        req = urllib.request.Request(
            upstream,
            data=self.rfile.read(length) if length else None,
            method=self.command,
            headers={"Authorization": f"Bearer {os.environ[credential_env]}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                status, data = resp.status, resp.read()
        except urllib.error.HTTPError as err:
            status, data = err.code, err.read()
        except OSError:
            status, data = 502, b'{"error": "upstream_unreachable"}'
        self._decide(200, scope, claims["sub"])
        self._reply(status, data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle  # noqa: N815


if __name__ == "__main__":
    token_file = os.environ.get("IDENTITY_TOKEN_FILE", "/run/identity/token")
    threading.Thread(target=drop_tokens, args=(token_file,), daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8000), Door).serve_forever()
