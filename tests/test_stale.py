"""A ranking stays in the log. Approval uses the estate as it is now."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dataclasses import replace

from ztagent.agents import (
    AuthorizationError,
    authorize_task,
    deny_task,
    ended_paths,
    packet_authorization,
    sync_ledger,
    views,
)
from ztagent.auditlog import AuditEvent, append_events, load_events
from ztagent.cli import main
from ztagent.estate import graph_to_dict, latest_graph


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

    def test_a_decided_owner_task_keeps_what_the_approver_saw(self) -> None:
        authorize_task(self.ledger, "cartographer:map", full=False, by="Ada Lopez")
        authorize_task(self.ledger, "assessor:rank", full=False, by="Ada Lopez")
        authorize_task(self.ledger, THEFT, full=False, by="Ada Lopez")
        authorize_task(self.ledger, OWNER, full=False, by="Ada Lopez")
        _events, state = sync_ledger(self.ledger)
        decided = next(item for item in views(state) if item.id == OWNER)
        self.assertEqual(decided.status, "authorized")
        self.assertEqual(decided.recommendation, "watch")
        self.assertEqual(decided.score, 44)
        self.assertEqual(decided.side_effects.get("opens"), [])
        self.assertIn("114", decided.assumption_note)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--ledger", str(self.ledger), "requests", "--all"])
        self.assertEqual(code, 0)
        text = stdout.getvalue()
        self.assertIn("recommend watch", text)
        self.assertIn("score 44", text)
        self.assertNotIn("owner_can_add_credential:p-ada:p-legacy", text)

    def test_removing_the_payroll_grant_first_keeps_the_owner(self) -> None:
        self._rank()
        authorize_task(
            self.ledger,
            "enforcer:expired_exception:g-vendor-payroll",
            full=False,
            by="Ada Lopez",
        )
        events, state = sync_ledger(self.ledger)
        by_id = {item.id: item for item in views(state)}
        self.assertEqual(by_id["enforcer:owner_can_add_credential:p-ada:p-vendor"].status, "retired")
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertEqual(graph.principal("p-vendor").owner_id, "p-ada")
        self.assertNotIn("g-vendor-payroll", graph.grants)
        self.assertNotIn("enforcer:unowned_principal:p-vendor", by_id)

    def test_removing_the_owner_first_opens_a_task_to_assign_one(self) -> None:
        self._rank()
        authorize_task(
            self.ledger,
            "enforcer:owner_can_add_credential:p-ada:p-vendor",
            full=False,
            by="Ada Lopez",
        )
        events, state = sync_ledger(self.ledger)
        by_id = {item.id: item for item in views(state)}
        opened = by_id["enforcer:unowned_principal:p-vendor"]
        self.assertEqual(opened.status, "pending")
        self.assertIn("owner_can_add_credential:p-ada:p-vendor", opened.side_effects.get("opens", []))
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertIsNone(graph.principal("p-vendor").owner_id)

    def test_full_enforcer_holds_a_fix_that_still_opens_a_finding(self) -> None:
        self._rank()
        authorize_task(self.ledger, THEFT, full=False, by="Ada Lopez")
        authorize_task(self.ledger, "enforcer", full=True, by="Ada Lopez")
        events, state = sync_ledger(self.ledger)
        by_id = {item.id: item for item in views(state)}
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertEqual(graph.principal("p-vendor").owner_id, "p-ada")
        self.assertEqual(graph.principal("p-etl").owner_id, "p-ada")
        self.assertNotIn("g-vendor-payroll", graph.grants)
        self.assertIn("g-etl-ledger", graph.grants)
        self.assertFalse(graph.grants["g-ada-etl-host"].standing)
        etl = by_id["enforcer:managed_identity_use:p-ada:p-etl"]
        self.assertEqual(etl.status, "authorized")
        self.assertEqual(etl.side_effects.get("opens"), [])
        self.assertEqual(by_id["enforcer:owner_can_add_credential:p-ada:p-vendor"].status, "retired")

    def test_full_enforcer_waits_for_a_person_on_a_management_group_removal(self) -> None:
        from ztagent.models import Resource, ResourceKind, Sensitivity

        self._rank()
        events, _state = sync_ledger(self.ledger)
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        corp = "/providers/Microsoft.Management/managementGroups/corp"
        graph.add_resource(Resource(corp, "Corp", ResourceKind.APP, Sensitivity.MODERATE))
        graph.add_resource(
            Resource("/subscriptions/sub-b", "Finance", ResourceKind.APP, Sensitivity.MODERATE, parent_id=corp)
        )
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, resource_id=corp, applies_to=("r-etl-host",))
        append_events(
            self.ledger,
            [
                AuditEvent(
                    id=f"evt-{len(events) + 1:04d}",
                    at=events[-1].at,
                    agent="cartographer",
                    kind="estate_noted",
                    message="The mapped estate shows Ada Lopez's Contributor at management group Corp.",
                    actor="cartographer",
                    data={"graph": graph_to_dict(graph)},
                )
            ],
        )
        authorize_task(self.ledger, "enforcer", full=True, by="Ada Lopez")
        events, state = sync_ledger(self.ledger)
        etl = {item.id: item for item in views(state)}["enforcer:managed_identity_use:p-ada:p-etl"]
        self.assertEqual(etl.status, "pending")
        self.assertIn("including Finance", etl.side_effects.get("wider_scope", ""))
        estate = latest_graph(events)
        self.assertIsNotNone(estate)
        self.assertTrue(estate.grants["g-ada-etl-host"].standing)

    def test_a_remap_keeps_an_authorized_fixture_fix_and_records_the_end(self) -> None:
        self._rank()
        authorize_task(
            self.ledger,
            "enforcer:owner_can_add_credential:p-ada:p-vendor",
            full=False,
            by="Ada Lopez",
        )
        _events, state = sync_ledger(self.ledger)
        self.assertEqual({item.id: item.status for item in views(state)}["cartographer:map~2"], "pending")
        authorize_task(self.ledger, "cartographer:map~2", full=False, by="Ada Lopez")
        events, state = sync_ledger(self.ledger)
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertIsNone(graph.principal("p-vendor").owner_id)
        accepted = next(
            event
            for event in events
            if event.kind == "task_accepted" and event.request_id == "cartographer:map~2"
        )
        self.assertIn("Source: contoso-fixture", accepted.message)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--ledger", str(self.ledger), "assess", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        ended = next(
            item
            for item in payload["ended_paths"]
            if item["packet_id"] == "owner_can_add_credential:p-ada:p-vendor"
        )
        self.assertTrue(ended["ended_at"])
        self.assertTrue(ended["decision_id"])

    def test_denying_a_remap_stops_the_next_read(self) -> None:
        self._rank()
        deny_task(
            self.ledger,
            "cartographer:map~2",
            by="Ada Lopez",
            reason="The directory has not changed.",
        )
        _events, state = sync_ledger(self.ledger)
        self.assertNotIn("cartographer:map~3", {item.id for item in views(state)})

    def _note(self, change) -> None:
        """Log the estate after a change made outside ZTAgent, as a later read would."""

        events = load_events(self.ledger)
        graph = latest_graph(events)
        change(graph)
        event = AuditEvent(
            id=f"evt-{len(events) + 1:04d}",
            at=events[-1].at,
            agent="cartographer",
            kind="estate_noted",
            message="The estate changed outside ZTAgent.",
            actor="cartographer",
            data={"graph": graph_to_dict(graph)},
        )
        append_events(self.ledger, [event])

    def _owned_by(self, owner_id):
        def change(graph) -> None:
            vendor = graph.principal("p-vendor")
            graph.principals[vendor.id] = replace(vendor, owner_id=owner_id, owner_ids=())

        return change

    def test_a_denied_path_that_ends_and_returns_is_a_new_decision(self) -> None:
        """Issue 3, from Julien Ly."""

        packet_id = "owner_can_add_credential:p-ada:p-vendor"
        first = f"enforcer:{packet_id}"
        self._rank()
        deny_task(self.ledger, first, by="Ada Lopez", reason="Payroll closes today.")
        self._note(self._owned_by("p-ada"))
        _events, state = sync_ledger(self.ledger)
        self.assertEqual(packet_authorization(state)[packet_id].id, first)
        self.assertEqual(ended_paths(state), [])

        for request_id in (f"{first}~2", f"{first}~3"):
            self._note(self._owned_by(None))
            _events, state = sync_ledger(self.ledger)
            decided = packet_authorization(state)[packet_id].id
            ended = ended_paths(state)[-1]
            self.assertEqual(ended["request_id"], decided)
            self.assertEqual(ended["decision_id"], state.denied[decided].id)
            self._note(self._owned_by("p-ada"))
            events, state = sync_ledger(self.ledger)
            current = packet_authorization(state)[packet_id]
            self.assertEqual((current.id, current.status), (request_id, "pending"))
            suggested = next(e for e in events if e.kind == "task_suggested" and e.request_id == request_id)
            self.assertIn(state.denied[decided].id, suggested.sources)
            if request_id.endswith("~2"):
                deny_task(self.ledger, request_id, by="Ada Lopez", reason="Still closing.")
        self.assertEqual(len(ended_paths(state)), 2)
        authorize_task(self.ledger, f"{first}~3", full=False, by="Ada Lopez")
        self.assertIsNone(latest_graph(load_events(self.ledger)).principal("p-vendor").owner_id)

    def test_a_denied_alert_is_not_recorded_as_ended(self) -> None:
        self._rank()
        deny_task(self.ledger, THEFT, by="Ada Lopez", reason="A known test.")
        _events, state = sync_ledger(self.ledger)
        self.assertIn(THEFT, state.denied)
        self.assertNotIn(THEFT, state.ended)

    def test_an_accepted_map_gap_that_returns_is_asked_again(self) -> None:
        def rbac(read):
            def change(graph) -> None:
                graph.principals["p-etl"] = replace(graph.principal("p-etl"), rbac_read=read)

            return change

        packet_id = "managed_identity_rbac_unread:p-etl"
        first = f"enforcer:{packet_id}"
        self._rank()
        self._note(rbac(False))
        authorize_task(self.ledger, first, full=False, by="Ada Lopez")
        _events, state = sync_ledger(self.ledger)
        self.assertNotIn(f"{first}~2", state.records)
        self._note(rbac(True))
        sync_ledger(self.ledger)
        self._note(rbac(False))
        _events, state = sync_ledger(self.ledger)
        self.assertEqual(packet_authorization(state)[packet_id].id, f"{first}~2")

    def test_a_returned_payroll_owner_path_opens_a_new_request(self) -> None:
        first = "enforcer:owner_can_add_credential:p-ada:p-vendor"
        second = "enforcer:owner_can_add_credential:p-ada:p-vendor~2"
        self._rank()
        authorize_task(self.ledger, first, full=False, by="Ada Lopez")
        events, state = sync_ledger(self.ledger)
        self.assertEqual({item.id: item.status for item in views(state)}[first], "authorized")
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertIsNone(graph.principal("p-vendor").owner_id)

        vendor = graph.principal("p-vendor")
        graph.principals[vendor.id] = replace(vendor, owner_id="p-ada")
        append_events(
            self.ledger,
            [
                AuditEvent(
                    id=f"evt-{len(events) + 1:04d}",
                    at=events[-1].at,
                    agent="cartographer",
                    kind="estate_noted",
                    message="The mapped estate shows Ada Lopez as owner of Vendor Payroll Connector again.",
                    actor="cartographer",
                    data={"graph": graph_to_dict(graph)},
                )
            ],
        )
        events, state = sync_ledger(self.ledger)
        by_id = {item.id: item for item in views(state)}
        self.assertEqual(by_id[first].status, "authorized")
        self.assertEqual(by_id[first].score, 99)
        returned = by_id[second]
        self.assertEqual(returned.status, "pending")
        self.assertEqual(returned.score, 99)
        self.assertTrue(returned.sources)
        suggested = next(
            event
            for event in events
            if event.kind == "task_suggested" and event.request_id == second
        )
        self.assertIn("returned after", suggested.message)
        self.assertIn(first, suggested.message)
        earlier = next(
            event
            for event in events
            if event.kind == "authorization_granted" and event.request_id == first
        )
        self.assertIn(earlier.id, suggested.sources)
        current = packet_authorization(state)["owner_can_add_credential:p-ada:p-vendor"]
        self.assertEqual(current.id, second)
        self.assertEqual(current.status, "pending")

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--ledger", str(self.ledger), "assess", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        packet = next(
            item
            for item in payload["packets"]
            if item["id"] == "owner_can_add_credential:p-ada:p-vendor"
        )
        self.assertEqual(packet["score"], 99)
        self.assertEqual(packet["authorization"], "pending")
        self.assertEqual(packet["request_id"], second)

        with self.assertRaises(AuthorizationError) as caught:
            authorize_task(self.ledger, first, full=False, by="Ada Lopez")
        self.assertIn("already authorized", str(caught.exception))

        authorize_task(self.ledger, second, full=False, by="Ada Lopez")
        events, state = sync_ledger(self.ledger)
        self.assertEqual({item.id: item.status for item in views(state)}[second], "authorized")
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertIsNone(graph.principal("p-vendor").owner_id)
        accepted = next(
            event
            for event in events
            if event.kind == "task_accepted" and event.request_id == second
        )
        self.assertTrue(accepted.data["applied"])

    def _rank(self) -> None:
        authorize_task(self.ledger, "cartographer:map", full=False, by="Ada Lopez")
        authorize_task(self.ledger, "assessor:rank", full=False, by="Ada Lopez")

    def _ledger(self, name: str) -> Path:
        return Path(self._temporary.name) / f"{name}.jsonl"

    def _owner(self, ledger: Path):
        _events, state = sync_ledger(ledger)
        return next(item for item in views(state) if item.id == OWNER)


if __name__ == "__main__":
    unittest.main()
