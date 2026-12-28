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
            {definition: ("Contributor", None)},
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

    def test_a_role_definition_is_read_as_actions(self) -> None:
        from ztagent.azure import role_permissions

        role = role_permissions(
            {
                "properties": {
                    "roleName": "Contributor",
                    "permissions": [
                        {
                            "actions": ["*"],
                            "notActions": ["Microsoft.Authorization/*/Write"],
                            "dataActions": [],
                            "notDataActions": [],
                        }
                    ],
                }
            }
        )
        self.assertTrue(role.allows("Microsoft.Compute/virtualMachines/write"))
        self.assertFalse(role.allows("Microsoft.Authorization/roleAssignments/write"))
        grant = assignment_grant(
            {
                "id": "/subscriptions/sub/providers/Microsoft.Authorization/roleAssignments/role-2",
                "properties": {
                    "principalId": "p-ada",
                    "scope": "/subscriptions/sub",
                    "condition": "@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] "
                    "ForAnyOfAnyValues:GuidEquals {acdd72a7}",
                },
            },
            "Role Based Access Control Administrator",
            role,
        )
        self.assertIs(grant.role, role)
        self.assertIn("RoleDefinitionId", grant.condition)

    def test_pim_and_deny_reads_record_what_was_not_read(self) -> None:
        from unittest import mock

        from ztagent import azure
        from ztagent.connectors import ConnectorError
        from ztagent.models import EVERYONE, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph

        host = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/etl"
        definition = "/providers/Microsoft.Authorization/roleDefinitions/b24988ac"
        graph = TrustGraph("azure")
        graph.add_principal(Principal(id="p-ada", name="Ada Lopez", kind=PrincipalKind.HUMAN))
        graph.add_resource(Resource(host, "etl", ResourceKind.APP, Sensitivity.MODERATE))

        def values(_token, path):
            if "roleEligibilityScheduleInstances" in path:
                return [
                    {
                        "id": host + "/providers/Microsoft.Authorization/roleEligibilityScheduleInstances/e1",
                        "properties": {
                            "principalId": "p-ada",
                            "principalType": "User",
                            "scope": host,
                            "roleDefinitionId": definition,
                            "endDateTime": "2027-01-31T00:00:00Z",
                        },
                    }
                ]
            if "roleAssignmentScheduleInstances" in path:
                raise ConnectorError("403")
            return [
                {
                    "id": "deny-1",
                    "properties": {
                        "scope": host,
                        "permissions": [{"actions": ["*"]}],
                        "principals": [{"id": EVERYONE}],
                    },
                }
            ]

        with mock.patch.object(azure, "_arm_values", side_effect=values):
            azure._read_pim_and_denies(graph, "t", host, {definition: ("Contributor", None)})
        eligible = next(iter(graph.grants.values()))
        self.assertEqual((eligible.standing, eligible.pim), (False, "eligible"))
        self.assertEqual(eligible.ends, "2027-01-31T00:00:00Z")
        resource = graph.resources[host]
        self.assertEqual(len(resource.denies), 1)
        self.assertEqual(resource.unread, ("PIM activations",))
        self.assertTrue(graph.denied(host, "p-ada", "Microsoft.Compute/virtualMachines/write"))

    def test_group_members_are_read_from_graph(self) -> None:
        from unittest import mock

        from ztagent import connectors
        from ztagent.models import Principal, PrincipalKind, TrustGraph

        graph = TrustGraph("tenant")
        graph.add_principal(Principal(id="grp", name="grp", kind=PrincipalKind.GROUP, members_read=False))
        with (
            mock.patch.object(connectors, "_graph_get", return_value={"displayName": "ETL Operators"}),
            mock.patch.object(
                connectors,
                "_graph_list",
                return_value=[
                    {"id": "u-1", "@odata.type": "#microsoft.graph.user", "displayName": "Ben", "userType": "Guest"}
                ],
            ) as listed,
        ):
            connectors.read_group_members(graph, "t")
        self.assertIn("transitiveMembers", listed.call_args.args[1])
        group = graph.principals["grp"]
        self.assertTrue(group.members_read)
        self.assertEqual(group.name, "ETL Operators")
        self.assertEqual(group.member_ids, ("u-1",))
        self.assertEqual(graph.principals["u-1"].kind, PrincipalKind.GUEST)

    def test_every_azure_page_is_read(self) -> None:
        from unittest import mock

        from ztagent import azure

        pages = {
            "/first": {"value": [{"id": "a"}], "nextLink": "https://management.azure.com/second"},
            "https://management.azure.com/second": {"value": [{"id": "b"}]},
        }
        with mock.patch.object(azure, "_arm", side_effect=lambda _token, _method, path, body=None: pages[path]):
            self.assertEqual([item["id"] for item in azure._arm_values("t", "/first")], ["a", "b"])

        bodies: list[dict] = []

        def graph_page(_token, _method, _path, body=None):
            bodies.append(body)
            if "options" not in body:
                return {"data": [{"id": "r1"}], "$skipToken": "next"}
            return {"data": [{"id": "r2"}]}

        with mock.patch.object(azure, "_arm", side_effect=graph_page):
            rows = azure._resource_graph("t", ["sub"])
        self.assertEqual([item["id"] for item in rows], ["r1", "r2"])
        self.assertEqual(bodies[1]["options"]["$skipToken"], "next")

    def test_agent_identities_have_no_standing_admin(self) -> None:
        graph = read_estate().graph
        for identity in IDENTITIES.values():
            grants = [grant for grant in graph.grants.values() if grant.principal_id == identity.principal_id]
            self.assertTrue(grants)
            self.assertTrue(all(not grant.standing for grant in grants))
            self.assertEqual(graph.principal(identity.principal_id).sponsor_id, "p-ada")


if __name__ == "__main__":
    unittest.main()
