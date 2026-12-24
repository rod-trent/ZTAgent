"""A ranking stays in the log. Approval uses the estate as it is now."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ztagent.agents import AuthorizationError, authorize_task, sync_ledger, views
from ztagent.auditlog import append_events, load_events
from ztagent.cli import main
from ztagent.estate import latest_graph


OWNER = "enforcer:unowned_principal:p-legacy"
GRANT = "enforcer:broad_data_consent:g-legacy-dir"
THEFT = "enforcer:token_theft:p-legacy"


class StaleRankingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.ledger = Path(self._temporary.name) / "audit.jsonl"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_rank_then_contain_matches_contain_then_rank(self) -> None:
        ranked_first = self._ledger("ranked-first")
        authorize_task(ranked_first, "cartographer:map", full=False, by="Ada Lopez")
        authorize_task(ranked_first, "assessor:rank", full=False, by="Ada Lopez")
        authorize_task(ranked_first, THEFT, full=False, by="Ada Lopez")

        contained_first = self._ledger("contained-first")
        authorize_task(contained_first, "cartographer:map", full=False, by="Ada Lopez")
        authorize_task(contained_first, THEFT, full=False, by="Ada Lopez")
        authorize_task(contained_first, "assessor:rank", full=False, by="Ada Lopez")

        first = self._owner(ranked_first)
        second = self._owner(contained_first)
        self.assertEqual(first.recommendation, "watch")
        self.assertEqual(first.score, 44)
        self.assertEqual(second.recommendation, first.recommendation)
        self.assertEqual(second.score, first.score)
        self.assertEqual(first.side_effects.get("opens"), [])
        self.assertEqual(second.side_effects.get("opens"), [])
        self.assertIn("114", first.assumption_note)
        self.assertEqual(second.assumption_note, "")

        events, state = sync_ledger(ranked_first)
        by_id = {item.id: item for item in views(state)}
        self.assertEqual(by_id[GRANT].status, "retired")
        rank = next(
            event
            for event in events
            if event.kind == "task_accepted" and event.request_id == "assessor:rank"
        )
        original = next(packet for packet in rank.data["packets"] if packet["id"] == "unowned_principal:p-legacy")
        self.assertEqual(original["score"], 114)
        self.assertEqual(original["recommendation"], "approve")
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertNotIn("g-legacy-dir", graph.grants)

    def test_authorizing_a_retired_grant_leaves_the_log_readable(self) -> None:
        authorize_task(self.ledger, "cartographer:map", full=False, by="Ada Lopez")
        authorize_task(self.ledger, "assessor:rank", full=False, by="Ada Lopez")
        authorize_task(self.ledger, THEFT, full=False, by="Ada Lopez")
        with self.assertRaises(AuthorizationError) as caught:
            authorize_task(self.ledger, GRANT, full=False, by="Ada Lopez")
        self.assertIn("no longer on the mapped estate", str(caught.exception))
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--ledger", str(self.ledger), "audit"])
        self.assertEqual(code, 0)
        self.assertIn("Audit log", stdout.getvalue())

    def test_full_enforcer_after_containment_does_not_stop_the_log(self) -> None:
        authorize_task(self.ledger, "cartographer:map", full=False, by="Ada Lopez")
        authorize_task(self.ledger, "assessor:rank", full=False, by="Ada Lopez")
        authorize_task(self.ledger, THEFT, full=False, by="Ada Lopez")
        authorize_task(self.ledger, "enforcer", full=True, by="Ada Lopez")
        events, state = sync_ledger(self.ledger)
        by_id = {item.id: item for item in views(state)}
        self.assertEqual(by_id[GRANT].status, "retired")
        self.assertEqual(by_id[OWNER].status, "authorized")
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertEqual(graph.principal("p-legacy").owner_id, "p-ada")
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--ledger", str(self.ledger), "requests"])
        self.assertEqual(code, 0)

    def test_a_grant_recorded_before_the_recheck_does_not_stop_later_commands(self) -> None:
        authorize_task(self.ledger, "cartographer:map", full=False, by="Ada Lopez")
        authorize_task(self.ledger, "assessor:rank", full=False, by="Ada Lopez")
        authorize_task(self.ledger, THEFT, full=False, by="Ada Lopez")
        events = load_events(self.ledger)
        granted = events[-1]
        append_events(
            self.ledger,
            [
                granted.__class__(
                    id=f"evt-{len(events) + 1:04d}",
                    at=granted.at,
                    agent="enforcer",
                    kind="authorization_granted",
                    message="Authorized this task.",
                    actor="Ada Lopez",
                    request_id=GRANT,
                    data={"via": "human", "rule_id": "broad_data_consent"},
                )
            ],
        )
        synced, state = sync_ledger(self.ledger)
        accepted = next(
            event
            for event in synced
            if event.kind == "task_accepted" and event.request_id == GRANT
        )
        self.assertFalse(accepted.data["applied"])
        self.assertIn("no longer on the mapped estate", accepted.message)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--ledger", str(self.ledger), "audit"])
        self.assertEqual(code, 0)
        self.assertEqual({item.id: item.status for item in views(state)}[GRANT], "authorized")

    def _ledger(self, name: str) -> Path:
        return Path(self._temporary.name) / f"{name}.jsonl"

    def _owner(self, ledger: Path):
        _events, state = sync_ledger(ledger)
        return next(item for item in views(state) if item.id == OWNER)


if __name__ == "__main__":
    unittest.main()
