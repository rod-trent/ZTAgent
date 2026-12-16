"""The simulated demo page uses the same agents as the command line."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ztagent.webapp import DemoSession, make_handler, run_demo


class DemoSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.session = DemoSession(Path(self._temporary.name) / "audit.jsonl")

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_cartographer_is_the_only_waiting_agent(self) -> None:
        data = self.session.snapshot()
        pending = [item["id"] for item in data["requests"] if item["status"] == "pending"]
        self.assertEqual(pending, ["cartographer:map"])
        self.assertIn("cartographer is asking to map", data["hint"])
        self.assertIsNone(data["map"])

    def test_authorizing_the_map_asks_the_assessor(self) -> None:
        data = self.session.authorize("cartographer:map", full=False, by="Ada Lopez", reason="")
        self.assertTrue(data["ok"])
        pending = [item["id"] for item in data["requests"] if item["status"] == "pending"]
        self.assertIn("assessor:rank", pending)
        self.assertEqual(data["map"]["principals"], 10)
        self.assertTrue(data["events"])

    def test_full_enforcer_grant_leaves_the_registrar_waiting(self) -> None:
        self.session.authorize("enforcer", full=True, by="Ada Lopez", reason="Access changes only.")
        self.session.authorize("cartographer:map", full=False, by="Ada Lopez", reason="")
        data = self.session.authorize("assessor:rank", full=False, by="Ada Lopez", reason="")
        by_id = {item["id"]: item for item in data["requests"]}
        self.assertEqual(by_id["enforcer:standing_privileged_role:g-chris-ga"]["status"], "authorized")
        self.assertEqual(by_id["enforcer:standing_privileged_role:g-chris-ga"]["via"], "full_task")
        self.assertEqual(by_id["registrar:agent_as_human:g-copilot-finance"]["status"], "pending")
        enforcer = next(agent for agent in data["agents"] if agent["id"] == "enforcer")
        self.assertEqual(enforcer["full"]["by"], "Ada Lopez")

    def test_reset_returns_to_the_cartographer(self) -> None:
        self.session.authorize("cartographer:map", full=False, by="Ada Lopez", reason="")
        data = self.session.reset()
        pending = [item["id"] for item in data["requests"] if item["status"] == "pending"]
        self.assertEqual(pending, ["cartographer:map"])

    def test_page_and_api_are_served(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.session))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as response:
                html = response.read().decode("utf-8")
            self.assertIn('id="queue"', html)
            self.assertIn("Five agents", html)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/demo.js") as response:
                self.assertEqual(response.status, 200)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/demo") as response:
                payload = json.load(response)
            self.assertEqual(payload["requests"][0]["id"], "cartographer:map")
        finally:
            server.shutdown()
            server.server_close()

    def test_posted_log_is_the_only_state(self) -> None:
        first = run_demo([], "snapshot", {})
        self.assertEqual(first["requests"][0]["id"], "cartographer:map")
        second = run_demo(
            first["events"],
            "authorize",
            {"target": "cartographer:map", "by": "Ada Lopez"},
        )
        self.assertTrue(second["ok"])
        pending = [item["id"] for item in second["requests"] if item["status"] == "pending"]
        self.assertIn("assessor:rank", pending)
        replayed = run_demo(second["events"], "snapshot", {})
        replayed_ids = [item["id"] for item in replayed["requests"] if item["status"] == "pending"]
        self.assertIn("assessor:rank", replayed_ids)
        self.assertNotIn("cartographer:map", replayed_ids)
        fresh = run_demo(second["events"], "reset", {})
        fresh_ids = [item["id"] for item in fresh["requests"] if item["status"] == "pending"]
        self.assertEqual(fresh_ids, ["cartographer:map"])

        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.session))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            posted = _post(
                port,
                {"action": "authorize", "events": first["events"], "target": "cartographer:map", "by": "Ada Lopez"},
            )
            self.assertEqual(posted["map"]["principals"], 10)
        finally:
            server.shutdown()
            server.server_close()

    def test_vercel_function_imports(self) -> None:
        spec = importlib.util.spec_from_file_location("ztagent_vercel_demo", ROOT / "api" / "demo.py")
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(issubclass(module.handler, BaseHTTPRequestHandler))


def _post(port: int, body: dict) -> dict:
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/demo",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request) as response:
        return json.load(response)


if __name__ == "__main__":
    unittest.main()
