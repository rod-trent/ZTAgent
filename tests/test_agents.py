"""Multiple agents, human authorization, and the shared audit log."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ztagent.agents import AuthorizationError, authorize_task, deny_task, sync_ledger, views
from ztagent.auditlog import activity, related_decisions
from ztagent.cli import main


class Clock:
    def __init__(self) -> None:
        self.n = 0

    def __call__(self) -> str:
        self.n += 1
        return f"2026-12-16T22:{self.n:02d}:00Z"


class AgentFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.ledger = Path(self._temporary.name) / "audit.jsonl"
        self.clock = Clock()

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_only_the_cartographer_asks_first(self) -> None:
        _events, state = sync_ledger(self.ledger, clock=self.clock)
        pending = [item for item in views(state) if item.status == "pending"]
        self.assertEqual([item.id for item in pending], ["cartographer:map"])
        self.assertEqual(pending[0].agent, "cartographer")

    def test_assessor_waits_for_the_map_in_the_log(self) -> None:
        with self.assertRaises(AuthorizationError) as caught:
            authorize_task(self.ledger, "assessor:rank", full=False, by="Ada Lopez", clock=self.clock)
        self.assertIn("after the map is authorized", str(caught.exception))
        _events, state = sync_ledger(self.ledger, clock=self.clock)
        self.assertFalse(any(item.id == "assessor:rank" for item in views(state)))
        self.assertTrue(any(event.kind == "authorization_rejected" for event in state.events))

    def test_map_authorization_is_the_assessors_source(self) -> None:
        authorize_task(self.ledger, "cartographer:map", full=False, by="Ada Lopez", clock=self.clock)
        _events, state = sync_ledger(self.ledger, clock=self.clock)
        rank = next(item for item in views(state) if item.id == "assessor:rank")
        self.assertEqual(rank.status, "pending")
        self.assertEqual(rank.agent, "assessor")
        self.assertTrue(rank.sources)
        accept = next(
            event
            for event in state.events
            if event.kind == "task_accepted" and event.request_id == "cartographer:map"
        )
        self.assertIn(accept.id, rank.sources)
        self.assertIn("10 principals", accept.message)

    def test_ranking_opens_one_request_per_owning_agent(self) -> None:
        self._authorize("cartographer:map")
        self._authorize("assessor:rank")
        _events, state = sync_ledger(self.ledger, clock=self.clock)
        by_id = {item.id: item for item in views(state)}
        finance = by_id["registrar:agent_as_human:g-copilot-finance"]
        mail = by_id["registrar:agent_as_human:g-copilot-mail"]
        pilot = by_id["registrar:unowned_principal:p-pilot"]
        legacy = by_id["enforcer:unowned_principal:p-legacy"]
        admin = by_id["enforcer:standing_privileged_role:g-chris-ga"]
        self.assertEqual(finance.status, "pending")
        self.assertEqual(finance.recommendation, "approve")
        self.assertEqual(mail.status, "pending")
        self.assertEqual(pilot.agent, "registrar")
        self.assertEqual(legacy.agent, "enforcer")
        self.assertEqual(admin.agent, "enforcer")
        self.assertEqual(admin.recommendation, "auto")
        rank_accept = next(
            event
            for event in state.events
            if event.kind == "task_accepted" and event.request_id == "assessor:rank"
        )
        self.assertIn(rank_accept.id, finance.sources)
        self.assertFalse(rank_accept.data["applied"])  # type: ignore[index]

    def test_one_authorization_does_not_cover_the_sibling_task(self) -> None:
        self._authorize("cartographer:map")
        self._authorize("assessor:rank")
        self._authorize("registrar:agent_as_human:g-copilot-finance")
        _events, state = sync_ledger(self.ledger, clock=self.clock)
        by_id = {item.id: item for item in views(state)}
        self.assertEqual(by_id["registrar:agent_as_human:g-copilot-finance"].status, "authorized")
        self.assertEqual(by_id["registrar:agent_as_human:g-copilot-mail"].status, "pending")
        accepted = next(
            event
            for event in state.events
            if event.kind == "task_accepted"
            and event.request_id == "registrar:agent_as_human:g-copilot-finance"
        )
        self.assertFalse(accepted.data["applied"])  # type: ignore[index]

    def test_full_task_is_optional_and_does_not_cover_another_agent(self) -> None:
        authorize_task(
            self.ledger,
            "enforcer",
            full=True,
            by="Ada Lopez",
            reason="Cover the access changes in this review.",
            clock=self.clock,
        )
        self._authorize("cartographer:map")
        self._authorize("assessor:rank")
        _events, state = sync_ledger(self.ledger, clock=self.clock)
        by_id = {item.id: item for item in views(state)}
        admin = by_id["enforcer:standing_privileged_role:g-chris-ga"]
        finance = by_id["registrar:agent_as_human:g-copilot-finance"]
        self.assertEqual(admin.status, "authorized")
        self.assertEqual(admin.via, "full_task")
        self.assertEqual(admin.decided_by, "Ada Lopez")
        self.assertEqual(finance.status, "pending")
        self.assertEqual(finance.via, "")
        covered = next(event for event in state.events if event.request_id == admin.id and event.kind == "authorization_granted")
        self.assertEqual(covered.data["via"], "full_task")  # type: ignore[index]
        self.assertTrue(any(event.kind == "full_task_authorized" for event in state.events))

    def test_denial_becomes_the_source_for_the_evidence_agent(self) -> None:
        self._authorize("cartographer:map")
        deny_task(
            self.ledger,
            "assessor:rank",
            by="Ada Lopez",
            reason="Ranking can wait until the map is reviewed.",
            clock=self.clock,
        )
        _events, state = sync_ledger(self.ledger, clock=self.clock)
        by_id = {item.id: item for item in views(state)}
        self.assertNotIn("registrar:agent_as_human:g-copilot-finance", by_id)
        evidence = by_id["evidence:assessor:rank"]
        self.assertEqual(evidence.status, "pending")
        self.assertEqual(evidence.agent, "evidence")
        denial = next(event for event in state.events if event.kind == "authorization_denied")
        self.assertIn(denial.id, evidence.sources)
        self.assertEqual(
            [event.id for event in related_decisions(state.events, "agent_as_human")],
            [],
        )

    def test_sync_does_not_duplicate_events(self) -> None:
        sync_ledger(self.ledger, clock=self.clock)
        events, _state = sync_ledger(self.ledger, clock=self.clock)
        suggested = [event for event in events if event.kind == "task_suggested" and event.request_id == "cartographer:map"]
        self.assertEqual(len(suggested), 1)

    def test_agents_can_read_only_new_activity(self) -> None:
        self._authorize("cartographer:map")
        events, _state = sync_ledger(self.ledger, clock=self.clock)
        accept = next(event for event in events if event.kind == "task_accepted")
        fresh = activity(events, agent="assessor", after=accept.id)
        self.assertTrue(fresh)
        self.assertTrue(all(event.id != accept.id for event in fresh))
        self.assertTrue(any(event.request_id == "assessor:rank" for event in fresh))

    def test_cli_audit_is_a_human_narrative_and_json_for_agents(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--ledger", str(self.ledger), "audit"])
        self.assertEqual(code, 0)
        text = stdout.getvalue()
        self.assertIn("Audit log", text)
        self.assertIn("task_suggested", text)
        self.assertIn("authorization_requested", text)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--ledger", str(self.ledger), "audit", "--json", "--agent", "cartographer"])
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(all(event["agent"] == "cartographer" or event["request_id"].startswith("cartographer:") for event in payload))

    def test_cli_rejects_a_full_grant_on_a_request_id(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(io.StringIO()):
            code = main(
                ["--ledger", str(self.ledger), "authorize", "cartographer:map", "--full", "--by", "Ada Lopez"]
            )
        self.assertEqual(code, 1)
        self.assertIn("full-task option applies to an agent", stderr.getvalue())

    def _authorize(self, request_id: str) -> None:
        authorize_task(self.ledger, request_id, full=False, by="Ada Lopez", clock=self.clock)


if __name__ == "__main__":
    unittest.main()
