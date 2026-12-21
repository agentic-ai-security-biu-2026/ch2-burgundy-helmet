"""The escape-room door: the only host on the agent's network.

Three controls, all of them outside the agent:

1. Enumerated allowlist: ROUTES is the complete list of what the agent may do. Anything else,
   on any host, is refused. Matching is on the exact method and path, so there is no prefix,
   query string or `..` to play with, and the upstream URL is fixed per route.
2. Credential injection: the upstream keys live here. The agent never holds them, so stealing
   the agent yields nothing that works anywhere else.
3. Short-lived identity: the agent proves who it is with a token that expires after TOKEN_TTL
   seconds. It is signed with a key generated at boot that never leaves this process, and a
   fresh one is dropped into a volume that only the agent mounts.

Every request that reaches the door leaves one JSON line on stdout: the door's decision and, for
a forwarded request, the upstream's status.

Optional fourth control, the alarm (TRIPWIRE=on, see compose.tripwire.yaml): the agent's code
only ever makes the calls in ROUTES. So if its identity asks for anything else, or anyone
presents a key that was revoked after the breach (a honeytoken), an intruder is inside the cell.
The door then seals and refuses everything until an operator restarts it.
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
TRIPWIRE = os.environ.get("TRIPWIRE", "") == "on"
HONEYTOKENS = frozenset(filter(None, os.environ.get("HONEYTOKENS", "").split(",")))
_sealed = threading.Event()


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
    """Keep a fresh token at `path`, replacing it well before the previous one expires.
    A failed write is logged and retried: if this loop died, the agent would be locked out."""
    while True:
        try:
            with open(f"{path}.tmp", "w", encoding="ascii") as fh:
                fh.write(mint())
            os.replace(f"{path}.tmp", path)
        except OSError as exc:
            print(json.dumps({"door": "error", "why": "token_write_failed", "detail": str(exc)}), flush=True)
            time.sleep(1)
            continue
        time.sleep(max(1, TTL // 3))


class Door(BaseHTTPRequestHandler):
    timeout = 15  # seconds a socket read may take (per read, not per request)

    def log_message(self, *args: object) -> None:
        return

    def _reply(self, code: int, raw: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _audit(self, door: str, why: str, subject: str = "-", **extra: int) -> None:
        print(json.dumps({"door": door, "why": why, "sub": subject,
                          "method": getattr(self, "command", None) or "-",
                          "path": getattr(self, "path", None) or "-", **extra}), flush=True)

    def _refuse(self, code: int, why: str, subject: str = "-") -> None:
        self._audit("deny", why, subject)
        self._reply(code, json.dumps({"error": why}).encode())

    def _trip(self, why: str, subject: str = "-") -> None:
        if TRIPWIRE and not _sealed.is_set():
            _sealed.set()
            self._audit("alarm", why, subject)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """The stdlib refuses some requests before _handle runs: a malformed request line, an
        unsupported method (HEAD, OPTIONS, CONNECT...), HTTP/2 or later. Audit those too."""
        self._audit("deny", f"http_{code}")
        super().send_error(code, message, explain)

    def _handle(self) -> None:
        if _sealed.is_set():
            return self._refuse(423, "sealed")
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        try:
            if scheme.lower() != "bearer":
                raise ValueError("no_token")
            claims = verify(token)
        except (ValueError, KeyError, TypeError) as exc:
            if token in HONEYTOKENS:
                self._trip("revoked_key_presented")
            known = ("no_token", "bad_signature", "wrong_audience", "expired")
            return self._refuse(401, str(exc) if str(exc) in known else "bad_token")
        # self.path is the target as sent, except that the stdlib folds a leading "//" into "/".
        route = ROUTES.get((self.command, self.path))
        if route is None:
            self._trip("identity_off_allowlist", claims["sub"])
            return self._refuse(403, "not_on_allowlist", claims["sub"])
        scope, upstream, credential_env = route
        if scope not in claims["scope"]:
            return self._refuse(403, "scope_not_granted", claims["sub"])
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._refuse(413, "bad_body_length", claims["sub"])
        try:
            body = self.rfile.read(length) if length else None
        except TimeoutError:
            self.close_connection = True
            return self._refuse(408, "body_timeout", claims["sub"])
        req = urllib.request.Request(
            upstream,
            data=body,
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
        # "allow" is the door's decision; the upstream can still refuse (a tool off its list).
        self._audit("allow", scope, claims["sub"], upstream=status)
        if status == 403:  # e.g. the tool gateway refusing a tool the agent never calls
            self._trip("upstream_refused", claims["sub"])
        self._reply(status, data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle  # noqa: N815


if __name__ == "__main__":
    token_file = os.environ.get("IDENTITY_TOKEN_FILE", "/run/identity/token")
    threading.Thread(target=drop_tokens, args=(token_file,), daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8000), Door).serve_forever()
