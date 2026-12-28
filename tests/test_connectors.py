"""Directory read, signal connectors, write-back, and agent identities."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ztagent.agents import authorize_task, sync_ledger
from ztagent.azure import assignment_grant, assignment_principal_type, hosts_from_resource_graph, parent_scopes
from ztagent.connectors import app_role_permission, managed_identity_link, managed_identity_resource, read_estate
from ztagent.estate import latest_graph
from ztagent.identities import IDENTITIES, charter_violations
from ztagent.writeback import WriteBackError, apply_authorized


class ConnectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.ledger = Path(self._temporary.name) / "audit.jsonl"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_map_is_not_read_before_authorization(self) -> None:
        events, _state = sync_ledger(self.ledger)
        self.assertIsNone(latest_graph(events))
        self.assertFalse(any(event.kind == "task_accepted" for event in events))

    def test_authorized_map_writes_the_graph_and_the_alert(self) -> None:
        authorize_task(self.ledger, "cartographer:map", full=False, by="Ada Lopez")
        events, state = sync_ledger(self.ledger)
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertIn("p-wi-enforcer", graph.principals)
        self.assertEqual(charter_violations(graph), [])
        alert = next(event for event in state.events if event.kind == "alert_recorded")
        self.assertIn("Legacy Sync", alert.message)
        task = next(item for item in state.records.values() if item.rule_id == "token_theft")
        self.assertEqual(task.agent, "enforcer")
        self.assertIn(alert.id, task.sources)

    def test_write_back_requires_authorization(self) -> None:
        graph = read_estate().graph
        with self.assertRaises(WriteBackError):
            apply_authorized(
                graph,
                agent="enforcer",
                rule_id="token_theft",
                packet=None,
                principal_id="p-legacy",
                authorized=False,
                source="contoso-fixture",
            )

    def test_authorized_gap_changes_the_mapped_estate(self) -> None:
        authorize_task(self.ledger, "cartographer:map", full=False, by="Ada Lopez")
        authorize_task(self.ledger, "assessor:rank", full=False, by="Ada Lopez")
        authorize_task(
            self.ledger,
            "registrar:agent_as_human:g-copilot-finance",
            full=False,
            by="Ada Lopez",
        )
        events, _state = sync_ledger(self.ledger)
        graph = latest_graph(events)
        self.assertIsNotNone(graph)
        self.assertNotIn("g-copilot-finance", graph.grants)
        self.assertIn("g-copilot-mail", graph.grants)
        accepted = next(
            event
            for event in events
            if event.kind == "task_accepted"
            and event.request_id == "registrar:agent_as_human:g-copilot-finance"
        )
        self.assertTrue(accepted.data["applied"])
        self.assertIn("ZTAgent Registrar", accepted.message)

    def test_system_assigned_alternative_names_name_the_azure_resource(self) -> None:
        host = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/etl"
        scope, found = managed_identity_link(["isExplicit=False", host])
        self.assertEqual(scope, "system")
        self.assertEqual(found, host)

    def test_user_assigned_alternative_names_do_not_name_a_compute_host(self) -> None:
        identity = (
            "/subscriptions/sub/resourceGroups/rg/providers/"
            "Microsoft.ManagedIdentity/userAssignedIdentities/etl"
        )
        scope, found = managed_identity_link(["isExplicit=True", identity])
        self.assertEqual(scope, "user")
        self.assertIsNone(found)
        self.assertEqual(managed_identity_resource(["isExplicit=True", identity]), identity)

    def test_app_role_ids_resolve_to_permission_names(self) -> None:
        role_id = "df021288-bdef-4463-88db-98f22de89214"
        self.assertEqual(
            app_role_permission(role_id, {role_id: "User.Read.All"}),
            "User.Read.All",
        )
        self.assertEqual(app_role_permission(role_id, {}), role_id)

    def test_azure_helpers_keep_inherited_scopes_and_user_assigned_hosts(self) -> None:
        host = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/etl"
        identity = (
            "/subscriptions/sub/resourceGroups/rg/providers/"
            "Microsoft.ManagedIdentity/userAssignedIdentities/etl"
        )
        self.assertEqual(
            parent_scopes(host),
            ["/subscriptions/sub", "/subscriptions/sub/resourceGroups/rg"],
        )
        hosts = hosts_from_resource_graph(
            identity,
            [
                {
                    "id": host,
                    "identity": {"userAssignedIdentities": {identity: {"principalId": "pid"}}},
                }
            ],
        )
        self.assertEqual(hosts, [host])
        grant = assignment_grant(
            {
                "id": host + "/providers/Microsoft.Authorization/roleAssignments/role-1",
                "properties": {
                    "principalId": "p-ada",
                    "scope": "/subscriptions/sub",
                    "roleDefinitionId": "/subscriptions/sub/providers/Microsoft.Authorization/roleDefinitions/b24988ac",
                },
            },
            "Contributor",
        )
        self.assertIsNotNone(grant)
        self.assertEqual(grant.permission, "Contributor")
        self.assertEqual(grant.resource_id, "/subscriptions/sub")
        self.assertEqual(
            assignment_principal_type({"properties": {"principalType": "Group"}}),
            "Group",
        )

    def test_a_management_group_assignment_is_kept_and_linked(self) -> None:
        from ztagent.azure import _add_assignment, link_management_groups, management_group_id
        from ztagent.models import Principal, PrincipalKind, TrustGraph

        host = "/subscriptions/sub-a/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/etl"
        definition = "/providers/Microsoft.Authorization/roleDefinitions/b24988ac"
        graph = TrustGraph("azure")
        graph.add_principal(Principal(id="p-ada", name="Ada Lopez", kind=PrincipalKind.HUMAN))
        _add_assignment(
            graph,
            "",
            {
                "id": "/providers/Microsoft.Management/managementGroups/corp/providers/"
                "Microsoft.Authorization/roleAssignments/ra-1",
                "properties": {
                    "principalId": "p-ada",
                    "principalType": "User",
                    "scope": "/providers/microsoft.management/managementGroups/corp",
                    "roleDefinitionId": definition,
                },
            },
            {definition: "Contributor"},
            applies_to=host,
        )
        corp = management_group_id("corp")
        grant = next(iter(graph.grants.values()))
        self.assertEqual(grant.resource_id, corp)
        self.assertEqual(grant.applies_to, (host,))
        self.assertFalse(graph.resources[corp].children_read)
        self.assertTrue(graph.reaches(grant, host))

        linked = link_management_groups(
            graph,
            [
                {
                    "subscriptionId": "sub-a",
                    "name": "Production",
                    "properties": {
                        "managementGroupAncestorsChain": [
                            {"name": "corp", "displayName": "Corp"},
                            {"name": "root", "displayName": "Tenant Root"},
                        ]
                    },
                }
            ],
        )
        self.assertEqual(linked, ["/subscriptions/sub-a"])
        self.assertEqual(graph.resources["/subscriptions/sub-a"].parent_id, corp)
        self.assertEqual(graph.resources[corp].parent_id, management_group_id("root"))
        self.assertEqual(graph.resources[corp].name, "Corp")

    def test_agent_identities_have_no_standing_admin(self) -> None:
        graph = read_estate().graph
        for identity in IDENTITIES.values():
            grants = [grant for grant in graph.grants.values() if grant.principal_id == identity.principal_id]
            self.assertTrue(grants)
            self.assertTrue(all(not grant.standing for grant in grants))
            self.assertEqual(graph.principal(identity.principal_id).sponsor_id, "p-ada")


if __name__ == "__main__":
    unittest.main()
