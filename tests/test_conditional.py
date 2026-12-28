"""Authentication contexts, the policies behind them, and Entra roles read from Graph."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from unittest import mock

from ztagent import connectors, entra
from ztagent.conditional import access_policy, context_check, entra_role_resource
from ztagent.connectors import ConnectorError
from ztagent.demo import contoso
from ztagent.engine import assess
from ztagent.estate import graph_from_dict, graph_to_dict
from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph
from ztagent.rules import map_read_gaps

USE = "managed_identity_use:p-ada:p-etl"
GA = "62e90394-69f5-4237-9190-012177145e10"
EVERY_TIME = {"signInFrequency": {"isEnabled": True, "frequencyInterval": "everyTime"}}


def policy(name="PIM", state="enabled", context="c1", users=None, controls=None, session=None, **conditions):
    return {
        "id": name.lower(),
        "displayName": name,
        "state": state,
        "conditions": {
            "clientAppTypes": ["all"],
            "userRiskLevels": [],
            "locations": None,
            "applications": {"includeAuthenticationContextClassReferences": [context]},
            "users": users or {"includeUsers": ["All"]},
            **conditions,
        },
        "grantControls": {"operator": "OR", "builtInControls": ["mfa"]} if controls is None else controls,
        "sessionControls": session,
    }


def estate(*policies, context="c1", read=True, controls=("authentication_context", "justification")):
    graph = contoso()
    grant = graph.grants["g-ada-etl-host"]
    graph.grants[grant.id] = replace(
        grant,
        standing=False,
        pim="eligible",
        activation_read=True,
        activation_controls=controls,
        activation_context=context,
    )
    if read:
        graph.access_policies = tuple(access_policy(item) for item in policies)
    return graph


class ContextTests(unittest.TestCase):
    def ranked(self, graph):
        result = assess(graph)
        packet = next((item for item in result.packets if item.id == USE), None)
        clear = {path.grant_id: path.activation for path in result.clear_paths}
        self.assertEqual(packet is None, "g-ada-etl-host" in clear)
        return packet, clear.get("g-ada-etl-host", "")

    def unread_settings_score(self) -> int:
        graph = estate()
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, activation_read=False)
        return self.ranked(graph)[0].score

    def test_an_unread_policy_ranks_like_unread_pim_settings(self) -> None:
        graph = estate(read=False)
        packet, _ = self.ranked(graph)
        self.assertEqual(packet.score, self.unread_settings_score())
        self.assertEqual(packet.evidence["activation"], "context_unread")
        self.assertIn("The Conditional Access policies behind c1 were not read", packet.summary)
        self.assertIn("The Conditional Access policies behind c1 were not read.", map_read_gaps(graph))
        other, _ = self.ranked(estate(read=False, context="c2"))
        self.assertIn("c2", other.summary)

    def test_report_only_and_disabled_policies_do_not_guard(self) -> None:
        packet, _ = self.ranked(estate(policy(state="enabledForReportingButNotEnforced")))
        self.assertEqual(packet.score, self.unread_settings_score())
        self.assertEqual(packet.evidence["activation"], "context_not_enforced")
        self.assertIn('"PIM" is in report-only mode', packet.summary)
        self.assertIn("PIM falls back to MFA only when no policy targets c1.", packet.summary)
        self.assertTrue(packet.action.startswith("Require approval to activate Contributor"))
        self.assertIn(USE, packet.side_effects.closes)
        packet, _ = self.ranked(estate(policy(state="disabled")))
        self.assertIn("is turned off", packet.summary)

    def test_no_policy_for_the_context_falls_back_to_mfa(self) -> None:
        _, clear = self.ranked(estate())
        self.assertIn("no Conditional Access policy targets c1, so PIM falls back to MFA", clear)
        _, clear = self.ranked(estate(policy(state="disabled", context="c9")))
        self.assertIn("falls back to MFA", clear)

    def test_an_enforced_policy_is_clear_and_shows_the_requirement(self) -> None:
        _, clear = self.ranked(estate(policy(), policy("Draft", state="enabledForReportingButNotEnforced")))
        self.assertIn("activation requires authentication context c1 and a justification", clear)
        self.assertIn('"PIM" asks for MFA', clear)
        self.assertIn("earlier in the session", clear)
        _, clear = self.ranked(estate(policy(session=EVERY_TIME)))
        self.assertIn("a new sign-in every time", clear)
        self.assertNotIn("earlier in the session", clear)

    def test_a_policy_that_leaves_the_person_out_does_not_guard(self) -> None:
        packet, _ = self.ranked(estate(policy(users={"includeUsers": ["All"], "excludeUsers": ["p-ada"]})))
        self.assertIn('"PIM" excludes Ada Lopez', packet.summary)
        packet, _ = self.ranked(estate(policy(users={"includeUsers": ["someone-else"]})))
        self.assertIn('"PIM" does not apply to Ada Lopez', packet.summary)
        # The role is not held yet during activation, so a policy scoped to it does not apply.
        packet, _ = self.ranked(estate(policy(users={"includeRoles": [GA]})))
        self.assertIn('"PIM" does not apply to Ada Lopez', packet.summary)

    def test_group_exclusions_use_membership_and_say_when_it_was_not_read(self) -> None:
        users = {"includeUsers": ["All"], "excludeGroups": ["Break-Glass"]}
        graph = estate(policy(users=users))
        packet, _ = self.ranked(graph)
        self.assertEqual(packet.evidence["activation"], "context_unevaluated")
        graph.memberships["p-ada"] = ()
        self.assertIsNone(self.ranked(graph)[0])
        graph.memberships["p-ada"] = ("break-glass",)
        self.assertIn("excludes Ada Lopez", self.ranked(graph)[0].summary)

    def test_weak_controls_and_narrow_conditions_do_not_guard(self) -> None:
        packet, _ = self.ranked(estate(policy(controls={"operator": "OR", "termsOfUse": ["t1"]})))
        self.assertIn("asks only for terms of use", packet.summary)
        either = {"operator": "OR", "builtInControls": ["mfa"], "termsOfUse": ["t1"]}
        self.assertIsNotNone(self.ranked(estate(policy(controls=either)))[0])
        self.assertIsNone(self.ranked(estate(policy(controls={**either, "operator": "AND"})))[0])
        packet, _ = self.ranked(estate(policy(controls={})))
        self.assertIn("has no grant requirement", packet.summary)
        packet, _ = self.ranked(estate(policy(signInRiskLevels=["high"])))
        self.assertEqual(packet.evidence["activation"], "context_unevaluated")
        self.assertIn("depends on sign-in risk", packet.summary)
        located = {"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]}
        self.assertIsNotNone(self.ranked(estate(policy(locations=located)))[0])
        self.assertIsNone(self.ranked(estate(policy(locations={"includeLocations": ["All"]})))[0])

    def test_an_authentication_strength_counts_when_it_satisfies_mfa(self) -> None:
        def strength(value):
            return {"operator": "OR", "authenticationStrength": {"displayName": "Custom", "requirementsSatisfied": value}}

        self.assertIsNone(self.ranked(estate(policy(controls=strength("mfa"))))[0])
        self.assertIsNotNone(self.ranked(estate(policy(controls=strength("none"))))[0])

    def test_approval_in_pim_still_guards_when_the_context_was_not_read(self) -> None:
        graph = estate(read=False, controls=("approval", "authentication_context"))
        self.assertIsNone(self.ranked(graph)[0])

    def test_one_excluded_member_ranks_when_a_group_is_eligible(self) -> None:
        graph = estate(policy(users={"includeUsers": ["All"], "excludeUsers": ["u-ben"]}))
        graph.add_principal(Principal(id="u-ben", name="Ben Ortiz", kind=PrincipalKind.HUMAN))
        graph.add_principal(
            Principal(id="g-ops", name="ETL Operators", kind=PrincipalKind.GROUP, member_ids=("p-ada", "u-ben"))
        )
        graph.grants["g-ada-etl-host"] = replace(graph.grants["g-ada-etl-host"], principal_id="g-ops")
        packets = {item.id: item for item in assess(graph).packets}
        self.assertNotIn(USE, packets)
        self.assertIn('"PIM" excludes Ben Ortiz', packets["managed_identity_use:u-ben:p-etl"].summary)
        self.assertEqual(context_check(graph, "c1", "g-ops").status, "not_enforced")

    def test_the_policies_survive_the_audit_log(self) -> None:
        graph = estate(policy(users={"includeUsers": ["All"], "excludeGroups": ["g1"]}))
        graph.memberships["p-ada"] = ("g1",)
        graph.unread = ("Entra PIM activations",)
        self.assertEqual(graph_from_dict(json.loads(json.dumps(graph_to_dict(graph)))), graph)
        self.assertIsNone(graph_from_dict(graph_to_dict(contoso())).access_policies)


class FailedHostReadTests(unittest.TestCase):
    def test_a_failed_host_read_keeps_the_identity_off_the_clear_list(self) -> None:
        for item, ranked in (("PIM eligible assignments", True), ("deny assignments", False)):
            graph = contoso()
            graph.grants.pop("g-ada-etl-host")
            self.assertIn("g-etl-ledger", [path.grant_id for path in assess(graph).clear_paths])
            graph.resources["r-etl-host"] = replace(graph.resources["r-etl-host"], unread=(item,))
            result = assess(graph)
            self.assertNotIn("g-etl-ledger", [path.grant_id for path in result.clear_paths])
            found = [packet for packet in result.packets if packet.id == "managed_identity_rbac_unread:p-etl"]
            self.assertEqual(bool(found), ranked)
            if ranked:
                self.assertIn("did not read who is eligible in PIM", found[0].summary)


class DirectoryRoleTests(unittest.TestCase):
    def rows(self):
        def item(grant_id, person, **extra):
            return {"id": grant_id, "principalId": person, "roleDefinitionId": GA, "directoryScopeId": "/", **extra}

        rules = [
            {"id": "Approval_EndUser_Assignment", "setting": {"isApprovalRequired": False}},
            {"id": "Enablement_EndUser_Assignment", "enabledRules": ["Justification"]},
            {"id": "AuthenticationContext_EndUser_Assignment", "isEnabled": True, "claimValue": "c1"},
        ]
        group = {"@odata.type": "#microsoft.graph.group", "displayName": "Tier 0"}
        return {
            "/roleDefinitions": [{"id": GA, "displayName": "Global Administrator"}],
            "/roleAssignments?": [item("a-chris", "chris"), item("a-ada", "ada"), item("a-gone", "deleted")],
            "/roleEligibilityScheduleInstances": [item("e-ada", "ada"), item("e-grp", "tier0", principal=group)],
            "/roleAssignmentScheduleInstances": [
                item("i-chris", "chris", assignmentType="Assigned"),
                item("i-ada", "ada", assignmentType="Activated", endDateTime="2026-12-28T18:00:00Z"),
            ],
            "/roleManagementPolicyAssignments": [{"roleDefinitionId": GA, "policy": {"rules": rules}}],
            "/conditionalAccess/policies": [
                policy(state="enabledForReportingButNotEnforced"),
                policy("Unrelated", context="c7"),
            ],
            "/transitiveMemberOf": [{"id": "BG"}, {"id": "other"}],
        }

    def read(self, rows):
        graph = TrustGraph("tenant")
        for person in ("ada", "chris"):
            graph.add_principal(Principal(id=person, name=person.title(), kind=PrincipalKind.HUMAN))

        def listed(_token, path):
            self.assertNotIn(" ", path)
            value = next(value for key, value in rows.items() if key in path)
            if isinstance(value, Exception):
                raise value
            return value

        with mock.patch.object(connectors, "_graph_list", side_effect=listed) as calls:
            entra.read_directory_roles(graph, "t")
            entra.read_conditional_access(graph, "t")
        return graph, [call.args[1] for call in calls.call_args_list]

    def test_entra_roles_pim_and_policies_are_read_from_graph(self) -> None:
        graph, _ = self.read(self.rows())
        self.assertEqual(set(graph.grants), {"a-chris", "a-ada", "e-ada", "e-grp"})
        self.assertTrue(graph.grants["a-chris"].standing)
        activated = graph.grants["a-ada"]
        self.assertEqual((activated.standing, activated.pim, activated.ends), (False, "activated", "2026-12-28T18:00:00Z"))
        self.assertEqual(graph.grants["e-ada"].activation_context, "c1")
        self.assertEqual(graph.principals["tier0"].kind, PrincipalKind.GROUP)
        self.assertEqual([item.name for item in graph.access_policies], ["PIM"])
        packets = {item.id: item for item in assess(graph).packets}
        self.assertIn("standing_privileged_role:a-chris", packets)
        ada = packets["unguarded_activation:e-ada"]
        self.assertIn("report-only mode", ada.summary)
        self.assertTrue(ada.ai_reachable)
        self.assertIn("also applies to Tier 0", ada.side_effects.wider_scope)

    def test_an_enforced_policy_clears_an_eligible_entra_role(self) -> None:
        rows = self.rows()
        users = {"includeUsers": ["All"], "excludeGroups": ["bg"]}
        rows["/conditionalAccess/policies"] = [policy(users=users)]
        graph, _ = self.read(rows)
        self.assertEqual(graph.memberships["ada"], ("bg",))
        self.assertIn("unguarded_activation:e-ada", {item.id for item in assess(graph).packets})
        rows["/transitiveMemberOf"] = [{"id": "other"}]
        graph, _ = self.read(rows)
        self.assertIn("e-ada", {path.grant_id for path in assess(graph).clear_paths})

    def test_failed_entra_reads_are_named(self) -> None:
        rows = self.rows()
        rows["/roleEligibilityScheduleInstances"] = ConnectorError("403")
        rows["/roleManagementPolicyAssignments"] = ConnectorError("403")
        graph, paths = self.read(rows)
        self.assertIn("Entra PIM eligible assignments were not read.", map_read_gaps(graph))
        self.assertFalse(graph.grants["a-ada"].activation_read)
        self.assertFalse(any("conditionalAccess" in path for path in paths))
        rows = self.rows()
        rows["/conditionalAccess/policies"] = ConnectorError("403")
        graph, _ = self.read(rows)
        self.assertIsNone(graph.access_policies)
        packets = {item.id: item for item in assess(graph).packets}
        self.assertEqual(packets["unguarded_activation:e-ada"].evidence["activation"], "context_unread")

    def test_an_assigned_role_that_is_also_activated_stays_standing(self) -> None:
        rows = self.rows()
        both = [{**item, "principalId": "ada"} for item in rows["/roleAssignmentScheduleInstances"]]
        rows["/roleAssignmentScheduleInstances"] = both
        graph, _ = self.read(rows)
        self.assertTrue(graph.grants["a-ada"].standing)

    def test_a_policy_scoped_to_a_role_the_person_already_holds_applies(self) -> None:
        graph = estate(policy(users={"includeRoles": [GA]}))
        role = entra_role_resource(GA)
        graph.add_resource(Resource(role, "Global Administrator", ResourceKind.DIRECTORY_ROLE, Sensitivity.MODERATE))
        graph.add_grant(Grant("a-ga", "p-ada", role, "Global Administrator", Mechanism.DIRECTORY_ROLE))
        self.assertEqual(context_check(graph, "c1", "p-ada").status, "enforced")

    def test_the_live_map_reads_roles_without_azure(self) -> None:
        with (
            mock.patch.object(connectors, "_graph_configured", return_value=True),
            mock.patch.object(connectors, "_read_graph", return_value=TrustGraph("tenant")),
            mock.patch.object(connectors, "_graph_token", return_value="t"),
            mock.patch("ztagent.azure.azure_configured", return_value=False),
            mock.patch.object(entra, "read_directory_roles") as roles,
            mock.patch.object(entra, "read_conditional_access") as policies,
        ):
            connectors.read_estate()
        roles.assert_called_once()
        policies.assert_called_once()


if __name__ == "__main__":
    unittest.main()
