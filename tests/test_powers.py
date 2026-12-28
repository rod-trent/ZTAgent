"""Permissions and Entra roles that lead to more access: other applications, groups, and access packages."""

from __future__ import annotations

import json
import os
import unittest
from dataclasses import replace
from unittest import mock

from test_groups import OWNER, USE, add_app, add_group, add_step, azure_group, contoso_alone, ranked, role_group

from ztagent import connectors, entra
from ztagent.connectors import ConnectorError
from ztagent.estate import graph_from_dict, graph_to_dict
from ztagent.groups import opens, scope_unread
from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph
from ztagent.policy import ROLE_POWERS, action_powers
from ztagent.rules import map_read_gaps
from ztagent.sideeffects import apply_fix
from ztagent.writeback import _graph_write

APPS = "permission_to_credentials:g-app-perm"
PACKAGES = "permission_to_packages:g-app-perm"
GROUPS = "permission_to_groups:g-role"
BEN_USE = "managed_identity_use:u-ben:p-etl"
APP_USE = "managed_identity_use:p-app:p-etl"
UNIT = "/administrativeUnits/a1"
CREDENTIALS = "Application.ReadWrite.All"
ASSIGNS = "RoleManagement.ReadWrite.Directory"


def add_role(graph, holder, name, scope="", grant_id="g-role", **fields):
    """An Entra role as the live reader maps it."""

    resource_id = f"entra-role/{name.lower().replace(' ', '-')}{scope}"
    if resource_id not in graph.resources:
        label = f"{name} (scoped to {scope})" if scope else name
        graph.add_resource(Resource(resource_id, label, ResourceKind.DIRECTORY_ROLE, Sensitivity.MODERATE))
    fields = {"standing": not fields.get("pim"), "activation_read": bool(fields.get("pim")), **fields}
    graph.add_grant(Grant(grant_id, holder, resource_id, name, Mechanism.DIRECTORY_ROLE, **fields))
    return graph


def add_target(graph, permission=ASSIGNS, kind=PrincipalKind.SERVICE_PRINCIPAL):
    """Tier Bot, an application that Deploy Bot does not own."""

    graph.add_principal(Principal(id="p-tier", name="Tier Bot", kind=kind))
    graph.add_grant(Grant("g-tier", "p-tier", "r-msgraph", permission, Mechanism.OAUTH_CONSENT))
    return graph


def small(permission=""):
    """Only Deploy Bot and Ben, so nothing else is reached."""

    graph = TrustGraph("small")
    graph.add_principal(Principal(id="u-ben", name="Ben Ortiz", kind=PrincipalKind.HUMAN))
    return add_app(graph, permission)


class CredentialTests(unittest.TestCase):
    def test_the_permission_is_worth_what_the_other_application_holds(self) -> None:
        graph = add_target(small(CREDENTIALS))
        packets, clear = ranked(graph)
        packet = packets[APPS]
        self.assertEqual(packet.disposition.value, "approve")
        self.assertIn("reaches Tier Bot (RoleManagement.ReadWrite.Directory on Microsoft Graph)", packet.summary)
        self.assertIn(("sensitivity:critical", 40), packet.factors)
        self.assertIn("Application.ReadWrite.OwnedBy", packet.action)
        self.assertNotIn("g-app-perm", clear)
        # Ben owns Deploy Bot, so he is worth as much.
        owner = packets["owner_can_add_credential:u-ben:p-app"]
        self.assertIn(("sensitivity:critical", 40), owner.factors)
        after = apply_fix(graph, packet)
        self.assertNotIn("g-app-perm", after.grants)
        self.assertNotIn(APPS, ranked(after)[0])

    def test_the_other_application_counts_for_what_its_groups_hold(self) -> None:
        graph = add_app(role_group(), CREDENTIALS)
        graph.add_principal(Principal(id="p-tier", name="Tier Bot", kind=PrincipalKind.SERVICE_PRINCIPAL))
        add_step(graph, "g-t0", "p-tier", OWNER, pim="")
        self.assertIn("Tier Bot (Global Administrator)", ranked(graph)[0][APPS].summary)

    def test_it_does_not_reach_a_managed_identity_or_itself(self) -> None:
        packets, clear = ranked(add_target(small(CREDENTIALS), kind=PrincipalKind.WORKLOAD))
        self.assertEqual(packets[APPS].disposition.value, "watch")
        self.assertNotIn("Tier Bot", packets[APPS].summary)
        self.assertNotIn("g-app-perm", clear)

    def test_two_applications_that_reach_each_other_end(self) -> None:
        packets, _ = ranked(add_target(small(CREDENTIALS), CREDENTIALS))
        self.assertIn("Tier Bot (Application.ReadWrite.All", packets[APPS].summary)
        self.assertIn("Deploy Bot (Application.ReadWrite.All", packets["permission_to_credentials:g-tier"].summary)

    def test_other_permissions_do_not_reach_applications(self) -> None:
        for permission in ("Application.Read.All", "Application.ReadWrite.OwnedBy"):
            self.assertNotIn(APPS, ranked(add_target(small(permission)))[0])
        graph = add_target(small())
        graph.add_grant(Grant("g-app-perm", "p-app", "r-msgraph", CREDENTIALS, Mechanism.DELEGATED_USER))
        self.assertNotIn(APPS, ranked(graph)[0])
        # Microsoft lists Directory.ReadWrite.All for adding a credential too.
        self.assertIn(APPS, ranked(add_target(small("Directory.ReadWrite.All")))[0])

    def test_a_managed_identity_with_the_permission_is_ranked_for_it(self) -> None:
        graph = add_target(add_app(azure_group(member_ids=("u-ben",))))
        graph.add_grant(Grant("g-app-perm", "p-etl", "r-msgraph", CREDENTIALS, Mechanism.OAUTH_CONSENT))
        packets, _ = ranked(graph)
        self.assertIn("Nightly ETL holds Application.ReadWrite.All", packets[BEN_USE].summary)
        self.assertIn(("sensitivity:critical", 40), packets[BEN_USE].factors)

    def test_a_custom_role_reaches_applications(self) -> None:
        graph = add_target(small())
        add_role(graph, "u-ben", "App Secrets Desk", powers=("credentials",))
        packet = ranked(graph)[0]["permission_to_credentials:g-role"]
        self.assertTrue(packet.title.startswith("Person can sign in as other applications"))
        self.assertIn("Make Ben Ortiz's standing App Secrets Desk eligible in PIM", packet.action)
        after = apply_fix(graph, packet)
        self.assertFalse(after.grants["g-role"].standing)
        self.assertNotIn(packet.id, ranked(after)[0])
        # Limited to one application, it reaches only that one.
        for covers, found in ((("p-tier",), True), (("p-other",), False)):
            graph = add_target(small())
            add_role(graph, "u-ben", "App Secrets Desk", "/reg-1", powers=("credentials",), applies_to=covers)
            packet = ranked(graph)[0]["permission_to_credentials:g-role"]
            self.assertEqual("Tier Bot" in packet.summary, found)

    def test_a_named_privileged_role_is_reported_again_only_for_what_it_reaches(self) -> None:
        packets, _ = ranked(add_role(small(), "u-ben", "Application Administrator"))
        self.assertIn("standing_privileged_role:g-role", packets)
        self.assertNotIn("permission_to_credentials:g-role", packets)
        packets, _ = ranked(add_role(add_target(small()), "u-ben", "Application Administrator"))
        self.assertIn("reaches Tier Bot", packets["permission_to_credentials:g-role"].summary)


class GroupRoleTests(unittest.TestCase):
    def test_a_person_with_the_role_reaches_what_the_group_holds(self) -> None:
        for name in ("Groups Administrator", "User Administrator", "Intune Administrator"):
            graph = add_role(azure_group(), "u-ben", name)
            packets, clear = ranked(graph)
            packet = packets[BEN_USE]
            self.assertIn(f"Ben Ortiz holds {name}, which lets them change who is in ETL Operators.", packet.summary)
            self.assertIn(f"Make Ben Ortiz's standing {name} eligible in PIM", packet.action)
            self.assertFalse({"g-role", "g-ops-etl-host"} & set(clear))
            after = apply_fix(graph, packet)
            self.assertFalse(after.grants["g-role"].standing)
            self.assertNotIn(BEN_USE, ranked(after)[0])

    def test_activation_controls_on_the_role_guard_the_path(self) -> None:
        graph = add_role(azure_group(), "u-ben", "Groups Administrator", pim="eligible")
        packet = ranked(graph)[0][BEN_USE]
        self.assertIn("is eligible in PIM for Groups Administrator", packet.summary)
        self.assertTrue(packet.action.startswith("Require approval or MFA to activate Groups Administrator"))
        self.assertNotIn(("standing", 12), packet.factors)
        self.assertNotIn(BEN_USE, ranked(apply_fix(graph, packet))[0])
        for control in ("approval", "mfa"):
            graph = add_role(
                azure_group(), "u-ben", "Groups Administrator", pim="eligible", activation_controls=(control,)
            )
            packets, clear = ranked(graph)
            self.assertFalse({BEN_USE, GROUPS} & set(packets))
            self.assertIn("g-role", clear)

    def test_an_application_with_the_role_loses_it(self) -> None:
        graph = add_role(add_app(azure_group()), "p-app", "Groups Administrator")
        packet = ranked(graph)[0][APP_USE]
        self.assertTrue(packet.action.startswith("Remove Groups Administrator from Deploy Bot."))
        after = apply_fix(graph, packet)
        self.assertNotIn("g-role", after.grants)
        self.assertNotIn(APP_USE, ranked(after)[0])

    def test_everyone_in_a_group_that_holds_the_role_is_ranked(self) -> None:
        graph = azure_group()
        add_group(graph, "g-help", "Help Desk", member_ids=("u-ben",))
        add_step(graph, "g-help", "p-ada")
        add_role(graph, "g-help", "Groups Administrator")
        packets, _ = ranked(graph)
        self.assertIn(
            "Ben Ortiz is a member of Help Desk. Help Desk holds Groups Administrator, which lets its members",
            packets[BEN_USE].summary,
        )
        self.assertIn("Ada Lopez is eligible in PIM to join Help Desk.", packets[USE].summary)
        graph.principals["g-help"] = replace(graph.principals["g-help"], members_read=False)
        packets, clear = ranked(graph)
        self.assertIn("role_group_unread:g-role", packets)
        self.assertNotIn("g-role", clear)

    def test_the_kind_of_group_and_its_protection_decide(self) -> None:
        cases = (
            ("Groups Administrator", ("role_assignable",), False),
            ("Groups Administrator", ("restricted",), False),
            ("Groups Administrator", ("synced",), False),
            ("Groups Administrator", ("dynamic",), True),
            ("Groups Administrator", ("unified",), True),
            ("Identity Governance Administrator", ("dynamic",), False),
            ("Intune Administrator", ("unified",), False),
            ("Intune Administrator", ("dynamic",), True),
            ("Teams Administrator", (), False),
            ("Teams Administrator", ("unified",), True),
            ("Global Reader", (), False),
        )
        for name, locks, open_ in cases:
            packets, _ = ranked(add_role(azure_group(locks=locks), "u-ben", name))
            self.assertEqual(BEN_USE in packets, open_, (name, locks))

    def test_a_scoped_role_reaches_only_its_scope(self) -> None:
        for locks, covers, open_ in (
            ((), ("g-ops",), True),
            (("restricted",), ("g-ops",), True),
            ((), ("g-other",), False),
        ):
            graph = azure_group(locks=locks)
            add_role(graph, "u-ben", "Groups Administrator", UNIT, applies_to=covers)
            self.assertEqual(BEN_USE in ranked(graph)[0], open_, (locks, covers))
        graph = add_role(small(), "u-ben", "Groups Administrator", UNIT)
        self.assertEqual(ranked(graph)[0][GROUPS].disposition.value, "watch")
        graph.unread = (scope_unread(graph.resources[graph.grants["g-role"].resource_id].name),)
        packet = ranked(graph)[0][GROUPS]
        self.assertEqual(packet.disposition.value, "approve")
        self.assertIn("did not read what that scope covers", packet.summary)

    def test_an_active_member_gains_nothing_new(self) -> None:
        graph = contoso_alone()
        graph.add_principal(Principal(id="u-ben", name="Ben Ortiz", kind=PrincipalKind.HUMAN))
        graph.add_resource(Resource("r-sub", "Production", ResourceKind.APP, Sensitivity.CRITICAL))
        add_group(graph, "g-sub", "Platform Team", member_ids=("u-ben",))
        graph.add_grant(Grant("g-owner", "g-sub", "r-sub", "Owner", Mechanism.GROUP))
        add_role(graph, "u-ben", "Groups Administrator")
        self.assertEqual(ranked(graph)[0][GROUPS].disposition.value, "watch")
        add_role(graph, "p-ada", "Groups Administrator", grant_id="g-ada-role")
        packet = ranked(graph)[0]["permission_to_groups:g-ada-role"]
        self.assertIn("reaches Owner on Production through the group Platform Team", packet.summary)
        self.assertIn(("sensitivity:critical", 40), packet.factors)


class HandOutTests(unittest.TestCase):
    def test_a_permission_that_makes_users_eligible_is_critical(self) -> None:
        packet = ranked(small("RoleEligibilitySchedule.ReadWrite.Directory"))[0]["permission_to_role:g-app-perm"]
        self.assertEqual(packet.title, "Application can make a user eligible for any Entra role")
        self.assertIn("The user still has to activate the role", packet.summary)
        self.assertNotIn("does not need a role or an activation", packet.summary)
        self.assertIn(("sensitivity:critical", 40), packet.factors)

    def test_access_packages_are_judged_by_what_the_catalogs_hold(self) -> None:
        graph = add_app(role_group(), "EntitlementManagement.ReadWrite.All")
        way = "group_path_to_role:p-app:g-t0-ga"
        packets, clear = ranked(graph)
        self.assertIn("The map did not read the catalogs.", packets[PACKAGES].summary)
        self.assertIn(("sensitivity:critical", 40), packets[PACKAGES].factors)
        self.assertNotIn(way, packets)
        self.assertNotIn("g-app-perm", clear)
        graph.catalog = {"g-t0": "Tier 0"}
        packets, _ = ranked(graph)
        self.assertIn("reaches Global Administrator through the group Tier 0", packets[PACKAGES].summary)
        self.assertIn(way, packets)
        self.assertFalse({PACKAGES, way} & set(ranked(apply_fix(graph, packets[PACKAGES]))[0]))
        graph.catalog = {}
        packets, _ = ranked(graph)
        self.assertEqual(packets[PACKAGES].disposition.value, "watch")
        self.assertNotIn(way, packets)
        for name, critical in (("Microsoft Graph", True), ("Cafeteria", False)):
            graph.catalog = {"x": name}
            packet = ranked(graph)[0][PACKAGES]
            self.assertEqual(packet.disposition.value, "approve")
            self.assertEqual(("sensitivity:critical", 40) in packet.factors, critical)

    def test_a_live_write_changes_nothing(self) -> None:
        names = ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET")
        cases = {
            APPS: add_target(small(CREDENTIALS)),
            PACKAGES: small("EntitlementManagement.ReadWrite.All"),
            GROUPS: add_role(small(), "u-ben", "Groups Administrator"),
            BEN_USE: add_role(azure_group(), "u-ben", "Groups Administrator"),
        }
        for packet_id, graph in cases.items():
            packet = ranked(graph)[0][packet_id]
            with (
                mock.patch.dict(os.environ, {name: "x" for name in names}),
                mock.patch("ztagent.writeback._graph_write_request") as request,
                mock.patch("ztagent.azure.delete_role_assignment") as deleted,
            ):
                raw = {"grant_id": packet.grant_id, "evidence": packet.evidence}
                self.assertIn("not changed", _graph_write(packet.rule_id, raw, packet.principal_id))
            request.assert_not_called()
            deleted.assert_not_called()

    def test_powers_and_catalogs_survive_the_audit_log(self) -> None:
        for catalog, powers in ((None, None), ({}, ()), ({"g": "Tier 0"}, ("credentials",))):
            graph = add_role(small(), "u-ben", "Desk", UNIT, powers=powers, applies_to=("g",))
            graph.catalog = catalog
            self.assertEqual(graph_from_dict(json.loads(json.dumps(graph_to_dict(graph)))), graph)


class ReadTests(unittest.TestCase):
    def test_actions_become_powers(self) -> None:
        base = "microsoft.directory/"
        for action, expected in (
            ("groups/members/update", {"security_members", "m365_members"}),
            ("groups.security/members/update", {"security_members"}),
            ("groups.unified/members/update", {"m365_members"}),
            ("groups.security/dynamicMembershipRule/update", {"security_rules"}),
            ("groupsAssignableToRoles/allProperties/update", {"role_groups"}),
            ("applications/credentials/update", {"credentials"}),
            ("servicePrincipals/credentials/update", {"instance_credentials"}),
            ("applications.myOrganization/allProperties/update", {"credentials"}),
            ("entitlementManagement/allProperties/allTasks", {"packages"}),
            ("groups/members/read", set()),
            ("groups/owners/update", {"security_members", "m365_members"}),
            ("groups/allProperties/allTasks", set()),
            ("applications/basic/update", set()),
        ):
            self.assertEqual(action_powers([base + action]), expected, action)

    def test_a_role_definition_overrides_the_name(self) -> None:
        action = "microsoft.directory/applications/credentials/update"
        self.assertIsNone(entra.role_powers({"displayName": "X"}))
        self.assertEqual(entra.role_powers({"rolePermissions": [{"allowedResourceActions": [action]}]}), ("credentials",))
        owned = {"rolePermissions": [{"allowedResourceActions": [action], "condition": "$SubjectIsOwner"}]}
        self.assertEqual(entra.role_powers(owned), ())
        grant = Grant("g", "p", "r", "Groups Administrator", Mechanism.DIRECTORY_ROLE)
        self.assertEqual(opens(grant), ROLE_POWERS["Groups Administrator"])
        self.assertEqual(opens(replace(grant, powers=())), frozenset())

    def read(self, rows, details=None):
        graph = small("EntitlementManagement.ReadWrite.All")
        graph.add_principal(Principal(id="sp-1", name="Payroll", kind=PrincipalKind.SERVICE_PRINCIPAL))
        found = [("roleDefinitions", [
            {
                "id": "custom",
                "displayName": "Desk",
                "rolePermissions": [
                    {
                        "allowedResourceActions": [
                            "microsoft.directory/groups/members/update",
                            "microsoft.directory/applications/credentials/update",
                        ]
                    }
                ],
            }
        ])]

        def listed(_token, path, version="v1.0"):
            for key, value in (*rows.items(), *found):
                if key in path:
                    if isinstance(value, Exception):
                        raise value
                    return value
            return []

        def got(_token, path):
            value = next((value for key, value in (details or {}).items() if key in path), ConnectorError("404"))
            if isinstance(value, Exception):
                raise value
            return value

        with (
            mock.patch.object(connectors, "_graph_list", side_effect=listed),
            mock.patch.object(connectors, "_graph_get", side_effect=got),
        ):
            entra.read_directory_roles(graph, "t")
            entra.read_catalogs(graph, "t")
        return graph

    def assigned(self, scope):
        return {"/roleAssignments": [
            {"id": "a", "roleDefinitionId": "custom", "principalId": "u-ben", "directoryScopeId": scope}
        ]}

    def test_a_custom_role_and_its_scope_are_read(self) -> None:
        graph = self.read(self.assigned("/"))
        self.assertEqual(graph.grants["a"].powers, ("credentials", "m365_members", "security_members"))
        self.assertEqual(graph.grants["a"].applies_to, ())
        graph = self.read({**self.assigned(UNIT), "/administrativeUnits/a1/members/microsoft.graph.group": [{"id": "g-ops"}]})
        self.assertEqual(graph.grants["a"].applies_to, ("g-ops",))
        apps = {"/applications/reg-1": {"appId": "app-1"}, "servicePrincipals(appId='app-1')": {"id": "sp-1"}}
        graph = self.read(self.assigned("/reg-1"), apps)
        self.assertEqual(graph.grants["a"].applies_to, ("reg-1", "sp-1"))

    def test_a_scope_that_was_not_read_is_recorded(self) -> None:
        for graph in (
            self.read(self.assigned("/reg-1")),
            self.read({**self.assigned(UNIT), "/administrativeUnits/": ConnectorError("403")}),
        ):
            self.assertTrue(any(note.startswith("The objects covered by Desk") for note in map_read_gaps(graph)))
            self.assertNotIn("a", ranked(graph)[1])

    def test_catalogs_are_read_only_when_something_can_hand_them_out(self) -> None:
        rows = {"catalogs/c1/resources": [{"originId": "g-t0", "displayName": "Tier 0"}], "/catalogs?": [{"id": "c1"}]}
        self.assertEqual(self.read(rows).catalog, {"g-t0": "Tier 0"})
        graph = self.read({"/catalogs?": ConnectorError("403")})
        self.assertIsNone(graph.catalog)
        self.assertIn("Entitlement management catalogs were not read.", map_read_gaps(graph))
        with mock.patch.object(connectors, "_graph_list") as listed:
            entra.read_catalogs(small("User.Read.All"), "t")
        listed.assert_not_called()

    def test_an_owner_that_graph_lists_later_is_kept(self) -> None:
        rows = {
            "/servicePrincipals?": [{"id": "first", "displayName": "First"}, {"id": "second", "displayName": "Second"}],
            "/servicePrincipals/first/owners": [{"id": "second"}],
        }
        with (
            mock.patch.object(connectors, "_graph_token", return_value="t"),
            mock.patch.object(
                connectors,
                "_graph_list",
                side_effect=lambda _token, path: next((value for key, value in rows.items() if key in path), []),
            ),
        ):
            graph = connectors._read_graph()
        self.assertEqual(graph.principals["first"].owner_ids, ("second",))


if __name__ == "__main__":
    unittest.main()
