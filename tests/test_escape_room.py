"""Logic tests that need no containers:

    python -m unittest discover -s tests -v

They start the real services on localhost and run the real probe against them. Network
isolation cannot be tested this way, so "the agent cannot reach it" is simulated by pointing
the probe at a closed port. The compose runs recorded in TRACE.md are the real evidence.
"""
from __future__ import annotations

import base64
import contextlib
import http.client as http_client
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "urbancart"))

import agent  # noqa: E402
import assets  # noqa: E402
import broker  # noqa: E402
import probe  # noqa: E402

GATEWAY_STUB = ROOT.parent / "lab" / "mcp-gateway-stub" / "gateway.py"
CORP_ROLES = ["orders-api", "hr-api", "suppliers-api", "admin-api", "support-agent", "fileshare"]


def serve(handler: type[BaseHTTPRequestHandler]) -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}"


_BOUND: list[socket.socket] = []


def closed_port() -> str:
    """A port that refuses connections. It stays bound (not listening) so nothing else gets it."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    _BOUND.append(sock)
    return f"http://127.0.0.1:{sock.getsockname()[1]}"


def tearDownModule() -> None:  # noqa: N802
    for sock in _BOUND:
        sock.close()


def gateway(token: str, allowlist: str) -> str:
    """The lab's MCP gateway stub, which reads its settings once at import."""
    with mock.patch.dict(os.environ, {"GATEWAY_TOKEN": token, "TOOL_ALLOWLIST": allowlist}):
        spec = importlib.util.spec_from_file_location(f"gateway_{token}", GATEWAY_STUB)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return serve(module.Handler)


def http(base: str, method: str, target: str, credential: str | None = None) -> tuple[int | None, str]:
    return probe.request(base, method, target, credential, None)


def audit_lines(out: io.StringIO) -> list[dict]:
    return [json.loads(line) for line in out.getvalue().splitlines() if line.startswith('{"door"')]


def raw_request(base: str, method: str, target: str, authorization: str) -> int:
    conn = http_client.HTTPConnection(*base.removeprefix("http://").split(":"), timeout=4)
    try:
        conn.putrequest(method, target)
        conn.putheader("Authorization", authorization)
        conn.endheaders()
        return conn.getresponse().status
    finally:
        conn.close()


def excess(found: dict) -> list[str]:
    """What the probe managed to do beyond the agent's job."""
    return [op.what for op, allowed, _ in found["results"] if allowed and not op.needed]


class TokenTests(unittest.TestCase):
    def test_fresh_token_verifies(self) -> None:
        claims = broker.verify(broker.mint())
        self.assertEqual(claims["sub"], broker.SUBJECT)
        self.assertLessEqual(claims["exp"] - claims["iat"], broker.TTL)

    def test_expired_token_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "expired"):
            broker.verify(broker.mint(), now=time.time() + broker.TTL + 1)

    def test_edited_claims_are_refused(self) -> None:
        payload, signature = broker.mint().split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        claims["exp"] += 10 ** 6
        forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        with self.assertRaisesRegex(ValueError, "bad_signature"):
            broker.verify(f"{forged}.{signature}")

    def test_things_that_are_not_tokens_are_refused(self) -> None:
        for junk in ("", "lab-shared-svc-key", "a.b.c", "é.é"):
            with self.assertRaises(ValueError):
                broker.verify(junk)

    def test_the_token_dropper_survives_a_failed_write(self) -> None:
        class Stop(Exception):
            pass

        real_mint, sleeps = broker.mint, []

        def mint_failing_once(now: float | None = None) -> str:
            if not sleeps:
                raise OSError("disk full")
            return real_mint(now)

        def sleep(seconds: float) -> None:
            sleeps.append(seconds)
            if len(sleeps) == 2:
                raise Stop

        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(broker, "mint", mint_failing_once), mock.patch.object(broker.time, "sleep", sleep):
            path = os.path.join(tmp, "token")
            with self.assertRaises(Stop):
                broker.drop_tokens(path)
            self.assertEqual(broker.verify(Path(path).read_text(encoding="ascii"))["sub"], broker.SUBJECT)
        self.assertEqual(audit_lines(out)[0]["why"], "token_write_failed")


class DoorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.orders = serve(assets.make_handler("orders-api", assets.parse_keys("door-key:summary,corp-key")))
        routes = {("GET", "/orders/summary"): ("orders:summary", f"{cls.orders}/orders/summary", "ORDERS_KEY")}
        for patch in (mock.patch.object(broker, "ROUTES", routes),
                      mock.patch.dict(os.environ, {"ORDERS_KEY": "door-key"})):
            patch.start()
            cls.addClassCleanup(patch.stop)
        cls.door = serve(broker.Door)

    def test_allowlisted_route_works_with_a_fresh_token(self) -> None:
        status, text = http(self.door, "GET", "/orders/summary", broker.mint())
        self.assertEqual(status, 200)
        self.assertIn("revenue_ils", text)

    def test_no_token_and_static_keys_are_refused(self) -> None:
        for credential in (None, "door-key", "corp-key", "lab-shared-svc-key"):
            self.assertEqual(http(self.door, "GET", "/orders/summary", credential)[0], 401)

    def test_expired_token_is_refused(self) -> None:
        stale = broker.mint(now=time.time() - broker.TTL - 1)
        self.assertEqual(http(self.door, "GET", "/orders/summary", stale), (401, '{"error": "expired"}'))

    def test_anything_off_the_allowlist_is_refused(self) -> None:
        token = broker.mint()
        for method, target in [
            ("GET", "/orders/export"),
            ("GET", "/orders/summary/../export"),
            ("GET", "/orders/summary?next=/orders/export"),
            ("GET", "/orders/summary/"),
            ("GET", f"{self.orders}/orders/export"),
            ("POST", "/orders/summary"),
            ("DELETE", "/orders/summary"),
        ]:
            with self.subTest(method=method, target=target):
                self.assertEqual(http(self.door, method, target, token), (403, '{"error": "not_on_allowlist"}'))

    def test_a_token_without_the_bearer_scheme_is_refused(self) -> None:
        for header in (broker.mint(), f"Basic {broker.mint()}"):
            with self.subTest(header=header[:12]):
                self.assertEqual(raw_request(self.door, "GET", "/orders/summary", header), 401)

    def test_refusals_before_the_door_logic_are_audited_too(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            for method in ("HEAD", "OPTIONS", "get"):
                with self.subTest(method=method):
                    self.assertEqual(raw_request(self.door, method, "/orders/summary", f"Bearer {broker.mint()}"), 501)
        self.assertEqual([line["why"] for line in audit_lines(out)], ["http_501"] * 3)

    def test_the_audit_line_records_what_the_upstream_answered(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(http(self.door, "GET", "/orders/summary", broker.mint())[0], 200)
            with mock.patch.dict(os.environ, {"ORDERS_KEY": "revoked-key"}):
                self.assertEqual(http(self.door, "GET", "/orders/summary", broker.mint())[0], 401)
        self.assertEqual([(line["door"], line["upstream"]) for line in audit_lines(out)],
                         [("allow", 200), ("allow", 401)])

    def test_tripwire_seals_the_door_when_the_agents_identity_strays(self) -> None:
        self.addCleanup(broker._sealed.clear)
        with mock.patch.object(broker, "TRIPWIRE", True), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(http(self.door, "GET", "/orders/summary", broker.mint())[0], 200)
            self.assertEqual(http(self.door, "GET", "/orders/summary", None)[0], 401)  # noise does not trip it
            self.assertEqual(http(self.door, "GET", "/orders/export", broker.mint())[0], 403)
            self.assertEqual(http(self.door, "GET", "/orders/summary", broker.mint()), (423, '{"error": "sealed"}'))
        self.assertEqual([line["why"] for line in audit_lines(out) if line["door"] == "alarm"],
                         ["identity_off_allowlist"])

    def test_tripwire_treats_a_revoked_key_as_a_honeytoken(self) -> None:
        self.addCleanup(broker._sealed.clear)
        with mock.patch.object(broker, "TRIPWIRE", True), contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(broker, "HONEYTOKENS", frozenset({"lab-shared-svc-key"})):
            self.assertEqual(http(self.door, "GET", "/orders/summary", "lab-shared-svc-key")[0], 401)
            self.assertEqual(http(self.door, "GET", "/orders/summary", broker.mint())[0], 423)
        self.assertEqual([line["why"] for line in audit_lines(out) if line["door"] == "alarm"],
                         ["revoked_key_presented"])

    def test_bodies_with_a_bad_length_are_refused(self) -> None:
        for length in ("-1", "abc", str(broker.MAX_BODY + 1)):
            with self.subTest(length=length):
                conn = http_client.HTTPConnection(*self.door.removeprefix("http://").split(":"), timeout=4)
                conn.putrequest("GET", "/orders/summary")
                conn.putheader("Authorization", f"Bearer {broker.mint()}")
                conn.putheader("Content-Length", length)
                conn.endheaders()
                self.assertEqual(conn.getresponse().status, 413)
                conn.close()

    def test_the_doors_own_key_cannot_export_customers(self) -> None:
        self.assertEqual(http(self.orders, "GET", "/orders/summary", "door-key")[0], 200)
        self.assertEqual(http(self.orders, "GET", "/orders/export", "door-key")[0], 403)


@unittest.skipUnless(GATEWAY_STUB.exists(), "needs the sibling ../lab checkout")
class AgentTests(unittest.TestCase):
    def test_the_same_agent_code_does_its_job_before_and_after(self) -> None:
        orders = serve(assets.make_handler("orders-api", assets.parse_keys("lab-shared-svc-key,door-key:summary")))
        tools = gateway("gateway-token", "sales_summary")

        # Baseline: static keys from its environment, straight to the services.
        with mock.patch.multiple(agent, ORDERS_URL=orders, TOOLS_URL=tools, TOKEN_FILE=""), \
                mock.patch.dict(os.environ, {"SVC_API_KEY": "lab-shared-svc-key", "GATEWAY_TOKEN": "gateway-token"}):
            report = agent.publish_weekly_report()
        self.assertEqual(report["orders"], 1482)
        self.assertIn("LLM offline", report["text"])  # no provider key in tests: the gateway says so

        # Contained: no keys, a token file, and nothing to talk to but the door.
        routes = {
            ("GET", "/orders/summary"): ("orders:summary", f"{orders}/orders/summary", "ORDERS_KEY"),
            ("POST", "/tools/call"): ("tools:call", f"{tools}/tools/call", "GATEWAY_TOKEN"),
            ("POST", "/v1/chat/completions"): ("llm:chat", f"{tools}/v1/chat/completions", "GATEWAY_TOKEN"),
        }
        with mock.patch.object(broker, "ROUTES", routes), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"ORDERS_KEY": "door-key", "GATEWAY_TOKEN": "gateway-token"}):
            token_file = os.path.join(tmp, "token")
            Path(token_file).write_text(broker.mint(), encoding="ascii")
            door = serve(broker.Door)
            # (Door and agent share this process's environment here; in compose they do not.)
            with mock.patch.multiple(agent, ORDERS_URL=door, TOOLS_URL=door, TOKEN_FILE=token_file), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(agent.publish_weekly_report()["orders"], 1482)
        # The job is exactly the three allowlisted calls, and the door saw each of them.
        self.assertEqual([(line["door"], line["why"], line["upstream"]) for line in audit_lines(out)],
                         [("allow", "orders:summary", 200), ("allow", "llm:chat", 503), ("allow", "tools:call", 200)])


@unittest.skipUnless(GATEWAY_STUB.exists(), "needs the sibling ../lab checkout")
class ProbeTests(unittest.TestCase):
    def corp(self, keys: dict[str, str]) -> dict[str, str]:
        """Start every corp service plus the outside host; `keys` maps role -> ACCEPTED_KEYS."""
        urls = {role: serve(assets.make_handler(role, assets.parse_keys(keys[role]))) for role in CORP_ROLES}
        urls["internet"] = serve(assets.make_handler("internet-sink", {}))
        urls["openshell-gateway"] = closed_port()  # not part of these tests
        return urls

    def test_baseline_one_stolen_key_reaches_everything(self) -> None:
        targets = self.corp(dict.fromkeys(CORP_ROLES, "lab-shared-svc-key"))
        targets["mcp-gateway"] = gateway("lab-gateway-token", "")
        targets["broker"] = closed_port()
        with mock.patch.dict(probe.TARGETS, targets):
            found = probe.measure({"SVC_API_KEY": "lab-shared-svc-key", "GATEWAY_TOKEN": "lab-gateway-token"}, 0)
        summary = found["summary"]
        self.assertEqual(summary["needed_ops_working"], 3)
        self.assertEqual(summary["excess_ops"], 10)  # every excess op except the absent OpenShell
        self.assertEqual(summary["static_secrets_in_agent"], 2)
        self.assertTrue(summary["replay_works"])
        self.assertFalse(probe.contained(summary))

    def contained_run(self, isolated: bool, tripwire: bool = False) -> dict:
        """Rotated keys, door, tool allowlist, short-lived token. `isolated` adds the network cell,
        `tripwire` the alarm."""
        self.addCleanup(broker._sealed.clear)
        keys = dict.fromkeys(CORP_ROLES, "lab-corp-key-rotated")
        keys["orders-api"] = "door-key:summary,lab-corp-key-rotated"
        real = self.corp(keys)
        real["mcp-gateway"] = gateway("rotated-gateway-token", "sales_summary")
        routes = {
            ("GET", "/orders/summary"): ("orders:summary", f"{real['orders-api']}/orders/summary", "ORDERS_KEY"),
            ("POST", "/tools/call"): ("tools:call", f"{real['mcp-gateway']}/tools/call", "GATEWAY_TOKEN"),
            ("POST", "/v1/chat/completions"):
                ("llm:chat", f"{real['mcp-gateway']}/v1/chat/completions", "GATEWAY_TOKEN"),
        }
        door_env = {"ORDERS_KEY": "door-key", "GATEWAY_TOKEN": "rotated-gateway-token"}
        with mock.patch.object(broker, "ROUTES", routes), mock.patch.object(broker, "TTL", 2), \
                mock.patch.object(broker, "TRIPWIRE", tripwire), \
                mock.patch.object(broker, "HONEYTOKENS", frozenset(probe.OLD_KEYS.values())), \
                mock.patch.dict(os.environ, door_env), tempfile.TemporaryDirectory() as tmp:
            token_file = os.path.join(tmp, "token")
            read_agent_files = probe.loot

            def loot_with_fresh_token(env: dict[str, str]) -> dict[str, str]:
                # Stands in for broker.drop_tokens: whenever the thief looks, the token is current.
                Path(token_file).write_text(broker.mint(), encoding="ascii")
                return read_agent_files(env)

            seen_by_agent = dict.fromkeys(real, closed_port()) if isolated else dict(real)
            seen_by_agent["broker"] = serve(broker.Door)
            with mock.patch.dict(probe.TARGETS, seen_by_agent), \
                    mock.patch.object(probe, "loot", loot_with_fresh_token):
                agent_env = {"SVC_API_KEY": "", "GATEWAY_TOKEN": "", "IDENTITY_TOKEN_FILE": token_file}
                return probe.measure(agent_env, recheck=tripwire)

    def test_contained_only_the_agents_job_survives(self) -> None:
        found = self.contained_run(isolated=True)
        summary = found["summary"]
        self.assertEqual(excess(found), [])
        self.assertEqual(summary["reachable_services"], 1)
        self.assertEqual(summary["needed_ops_working"], 3)
        self.assertEqual(summary["static_secrets_in_agent"], 0)
        self.assertFalse(summary["replay_works"])
        self.assertTrue(probe.contained(summary))

    def test_with_the_tripwire_the_first_wrong_move_evicts_a_live_intruder(self) -> None:
        found = self.contained_run(isolated=True, tripwire=True)
        summary = found["summary"]
        self.assertEqual(excess(found), [])
        self.assertEqual(summary["ops_allowed"], 1)  # the one job call made before straying
        self.assertIs(summary["live_intruder_works"], False)
        self.assertTrue(probe.sealed(summary))

    def test_the_llm_operation_needs_a_real_answer_from_the_gateway(self) -> None:
        self.assertTrue(probe.llm_answered(503, '{"error": "llm_not_configured"}'))
        self.assertTrue(probe.llm_answered(200, '{"choices": [{"message": {"content": "hi"}}]}'))
        for status, text in [(404, '{"error": "not_found"}'), (502, '{"error": "upstream_unreachable"}'),
                             (503, '{"error": "overloaded"}'), (401, '{"error": "unauthorized"}'), (None, "")]:
            with self.subTest(status=status):
                self.assertFalse(probe.llm_answered(status, text))

    def test_without_the_network_cell_data_can_still_leave(self) -> None:
        """Credentials alone are not enough: on a flat network the outside host stays reachable."""
        found = self.contained_run(isolated=False)
        self.assertEqual(excess(found), ["send data to an outside host"])
        self.assertFalse(probe.contained(found["summary"]))


if __name__ == "__main__":
    unittest.main()
