"""Charter and ranking tests for the read-only path engine."""

from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ztagent.cli import main
from ztagent.demo import contoso
from ztagent.engine import assess
from ztagent.models import (
    AccessException,
    Disposition,
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    ResourceKind,
    Sensitivity,
    TrustGraph,
)
from ztagent.policy import is_broad, is_cold, is_privileged

DEMO_ORDER = [
    "agent_as_human:g-copilot-finance",
    "agent_as_human:g-copilot-mail",
    "fresh_broad_agent_tool:g-mcp-sites",
    "broad_data_consent:g-legacy-dir",
    "permission_to_credentials:g-legacy-dir",
    "stale_secret:p-legacy",
    "unowned_principal:p-legacy",
    "owner_can_add_credential:p-ada:p-vendor",
    "broad_data_consent:g-webhook-mail",
    "stale_secret:p-webhook",
    "unowned_principal:p-webhook",
    "expired_exception:g-vendor-payroll",
    "standing_privileged_role:g-chris-ga",
    "unattested_sensitive_access:g-guest-payroll",
    "unowned_principal:p-pilot",
    "managed_identity_use:p-ada:p-etl",
]

DEMO_DISPOSITIONS = {
    "agent_as_human:g-copilot-finance": "approve",
    "agent_as_human:g-copilot-mail": "approve",
    "fresh_broad_agent_tool:g-mcp-sites": "approve",
    "broad_data_consent:g-legacy-dir": "approve",
    "permission_to_credentials:g-legacy-dir": "approve",
    "stale_secret:p-legacy": "approve",
    "unowned_principal:p-legacy": "approve",
    "owner_can_add_credential:p-ada:p-vendor": "approve",
    "broad_data_consent:g-webhook-mail": "auto",
    "stale_secret:p-webhook": "auto",
    "unowned_principal:p-webhook": "approve",
    "expired_exception:g-vendor-payroll": "auto",
    "standing_privileged_role:g-chris-ga": "auto",
    "unattested_sensitive_access:g-guest-payroll": "approve",
    "unowned_principal:p-pilot": "watch",
    "managed_identity_use:p-ada:p-etl": "watch",
}


def _graph(principal: Principal, resource: Resource, grant: Grant) -> TrustGraph:
    graph = TrustGraph("unit")
    graph.add_principal(principal)
    graph.add_resource(resource)
    graph.add_grant(grant)
    return graph


def _human(principal_id: str = "p1", **kwargs: object) -> Principal:
    values = dict(
        id=principal_id,
        name="Pat Example",
        kind=PrincipalKind.HUMAN,
        strong_auth=True,
        attested=True,
        created_days_ago=10,
        last_used_days=1,
    )
    values.update(kwargs)
    return Principal(**values)  # type: ignore[arg-type]


def _data(sensitivity: Sensitivity = Sensitivity.HIGH, kind: ResourceKind = ResourceKind.DATA) -> Resource:
    return Resource("r1", "Sensitive store", kind, sensitivity, "p-owner")


def _grant(**kwargs: object) -> Grant:
    values = dict(
        id="g1",
        principal_id="p1",
        resource_id="r1",
        permission="Files.Read.Selected",
        mechanism=Mechanism.GROUP,
        standing=False,
        created_days_ago=10,
        last_used_days=1,
    )
    values.update(kwargs)
    return Grant(**values)  # type: ignore[arg-type]


class PolicyTests(unittest.TestCase):
    def test_broad_and_privileged_are_distinct(self) -> None:
        self.assertTrue(is_broad("Files.ReadWrite.All"))
        self.assertTrue(is_broad("Custom.Read.All"))
        self.assertFalse(is_broad("Files.Read.Selected"))
        self.assertFalse(is_broad("Global Administrator"))
        self.assertTrue(is_privileged("Global Administrator"))

    def test_cold_requires_age_and_disuse(self) -> None:
        self.assertFalse(is_cold(None, 89))
        self.assertFalse(is_cold(1, 400))
        self.assertFalse(is_cold(None, 400))
        self.assertFalse(is_cold(400, None))
        self.assertTrue(is_cold(90, 90))
        self.assertFalse(is_cold(89, 90))


class CharterTests(unittest.TestCase):
    def test_demo_dispositions_and_order(self) -> None:
        result = assess(contoso())
        self.assertEqual([packet.id for packet in result.packets], DEMO_ORDER)
        self.assertEqual(
            {packet.id: packet.disposition.value for packet in result.packets},
            DEMO_DISPOSITIONS,
        )
        scores = [packet.score for packet in result.packets]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_demo_is_deterministic(self) -> None:
        first = [packet.id for packet in assess(contoso()).packets]
        second = [packet.id for packet in assess(contoso()).packets]
        self.assertEqual(first, second)

    def test_clear_paths_are_the_healthy_grants(self) -> None:
        result = assess(contoso())
        self.assertEqual(
            [path.grant_id for path in result.clear_paths],
            ["g-ada-ga", "g-ada-wiki"],
        )
        ada_ga = next(path for path in result.clear_paths if path.grant_id == "g-ada-ga")
        self.assertFalse(ada_ga.standing)
        self.assertEqual(ada_ga.permission, "Global Administrator")

    def test_finance_packet_is_the_delegated_agent(self) -> None:
        packet = assess(contoso()).packets[0]
        self.assertEqual(packet.id, "agent_as_human:g-copilot-finance")
        self.assertTrue(packet.ai_reachable)
        self.assertIn("workload identity", packet.action)
        self.assertIn("Re-enable delegated grant g-copilot-finance", packet.rollback)
        names = [name for name, _points in packet.factors]
        self.assertIn("sensitivity:critical", names)
        self.assertIn("delegation", names)
        self.assertFalse(packet.executed)

    def test_assigning_an_owner_opens_the_credential_path(self) -> None:
        packet = next(
            item for item in assess(contoso()).packets if item.id == "unowned_principal:p-legacy"
        )
        effects = packet.side_effects
        self.assertIsNotNone(effects)
        self.assertIn("unowned_principal:p-legacy", effects.closes)
        self.assertIn("owner_can_add_credential:p-ada:p-legacy", effects.opens)
        deltas = {item.packet_id: item.delta for item in effects.score_deltas}
        self.assertEqual(deltas["broad_data_consent:g-legacy-dir"], -10)
        self.assertEqual(deltas["stale_secret:p-legacy"], -10)
        self.assertIn("Ada Lopez", packet.action)
        self.assertIn("owner", packet.action)

    def test_sponsor_closes_the_gap_without_opening_a_credential_path(self) -> None:
        packets = {item.id: item for item in assess(contoso()).packets}
        self.assertNotIn("owner_can_add_credential:p-ada:p-copilot", packets)
        self.assertNotIn("owner_can_add_credential:p-ada:p-mcp", packets)
        pilot = packets["unowned_principal:p-pilot"]
        self.assertIn("sponsor", pilot.action)
        self.assertEqual(pilot.side_effects.opens, ())
        self.assertIn("unowned_principal:p-pilot", pilot.side_effects.closes)

    def test_a_missing_managed_identity_host_is_not_a_clear_path(self) -> None:
        from dataclasses import replace

        graph = contoso()
        etl = graph.principal("p-etl")
        graph.principals[etl.id] = replace(etl, host_resource_id=None)
        result = assess(graph)
        packets = {item.id: item for item in result.packets}
        self.assertNotIn("managed_identity_use:p-ada:p-etl", packets)
        finding = packets["managed_identity_host_unread:p-etl"]
        self.assertIn("did not read the Azure resource", finding.summary)
        clear = [path.grant_id for path in result.clear_paths]
        self.assertNotIn("g-etl-ledger", clear)
        self.assertNotIn("g-ada-etl-host", clear)
        self.assertEqual(clear, ["g-ada-ga", "g-ada-wiki"])

    def test_inherited_contributor_reaches_the_managed_identity(self) -> None:
        from dataclasses import replace

        graph = contoso()
        graph.add_resource(
            Resource(
                "r-etl-sub",
                "Contoso subscription",
                ResourceKind.APP,
                Sensitivity.MODERATE,
            )
        )
        host = graph.resource("r-etl-host")
        graph.resources[host.id] = replace(host, parent_id="r-etl-sub")
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, resource_id="r-etl-sub")
        packets = {item.id: item for item in assess(graph).packets}
        packet = packets["managed_identity_use:p-ada:p-etl"]
        self.assertEqual(packet.evidence.get("inherited"), "true")
        self.assertIn("reaches", packet.summary)

    def test_a_group_contributor_assignment_stays_a_finding(self) -> None:
        graph = contoso()
        graph.grants.pop("g-ada-etl-host")
        graph.add_principal(
            Principal(
                id="g-ops",
                name="g-ops",
                kind=PrincipalKind.GROUP,
                members_read=False,
            )
        )
        graph.add_grant(
            Grant(
                "g-ops-etl-host",
                "g-ops",
                "r-etl-host",
                "Contributor",
                Mechanism.GROUP,
                standing=True,
            )
        )
        result = assess(graph)
        packets = {item.id: item for item in result.packets}
        self.assertNotIn("managed_identity_use:p-ada:p-etl", packets)
        finding = packets["managed_identity_group_unread:g-ops-etl-host:p-etl"]
        self.assertIn("Membership was not checked", finding.summary)
        self.assertIn("Who benefits from it is not known yet", finding.summary)
        clear = [path.grant_id for path in result.clear_paths]
        self.assertNotIn("g-etl-ledger", clear)
        self.assertNotIn("g-ops-etl-host", clear)

        none = contoso()
        none.grants.pop("g-ada-etl-host")
        self.assertNotEqual(
            [packet.id for packet in result.packets],
            [packet.id for packet in assess(none).packets],
        )

    def test_contributor_at_an_unlinked_management_group_stays_a_finding(self) -> None:
        from dataclasses import replace

        from ztagent.rules import map_read_gaps

        corp = "/providers/Microsoft.Management/managementGroups/corp"
        graph = contoso()
        graph.add_resource(Resource(corp, "corp", ResourceKind.APP, Sensitivity.MODERATE, children_read=False))
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, resource_id=corp, applies_to=("r-etl-host",))
        result = assess(graph)
        packets = {item.id: item for item in result.packets}
        packet = packets["managed_identity_use:p-ada:p-etl"]
        self.assertIn("management group corp", packet.side_effects.summary)
        self.assertIn("full reach is not known", packet.side_effects.summary)
        clear = [path.grant_id for path in result.clear_paths]
        self.assertNotIn("g-etl-ledger", clear)
        self.assertNotIn("g-ada-etl-host", clear)
        notes = " ".join(map_read_gaps(graph))
        self.assertIn("did not link", notes)
        self.assertIn("subscriptions under it were not read", notes)

    def test_removing_a_management_group_assignment_names_the_other_subscription(self) -> None:
        from dataclasses import replace

        corp = "/providers/Microsoft.Management/managementGroups/corp"
        graph = contoso()
        graph.add_resource(Resource(corp, "Corp", ResourceKind.APP, Sensitivity.MODERATE))
        graph.add_resource(
            Resource("/subscriptions/sub-a", "Production", ResourceKind.APP, Sensitivity.MODERATE, parent_id=corp)
        )
        graph.add_resource(
            Resource("/subscriptions/sub-b", "Finance", ResourceKind.APP, Sensitivity.MODERATE, parent_id=corp)
        )
        host = graph.resource("r-etl-host")
        graph.resources[host.id] = replace(host, parent_id="/subscriptions/sub-a")
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, resource_id=corp)
        packet = next(item for item in assess(graph).packets if item.id == "managed_identity_use:p-ada:p-etl")
        wider = packet.side_effects.wider_scope
        self.assertIn("management group Corp", wider)
        self.assertIn("including Finance", wider)
        self.assertNotIn("Production", wider)
        self.assertIn(wider, packet.side_effects.summary)

        direct = next(item for item in assess(contoso()).packets if item.id == "managed_identity_use:p-ada:p-etl")
        self.assertEqual(direct.side_effects.wider_scope, "")

    def test_a_role_ranks_by_what_it_allows_on_the_host(self) -> None:
        from dataclasses import replace

        from ztagent.models import RolePermissions

        vm = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/etl"

        def run(name: str, role: RolePermissions, condition: str = ""):
            graph = contoso()
            host = graph.resources.pop("r-etl-host")
            graph.resources[vm] = replace(host, id=vm)
            etl = graph.principal("p-etl")
            graph.principals[etl.id] = replace(etl, host_resource_id=vm, host_resource_ids=(vm,))
            grant = graph.grants["g-ada-etl-host"]
            graph.grants[grant.id] = replace(
                grant, resource_id=vm, permission=name, role=role, condition=condition
            )
            result = assess(graph)
            packet = next(
                (item for item in result.packets if item.id == "managed_identity_use:p-ada:p-etl"),
                None,
            )
            return packet, [path.grant_id for path in result.clear_paths]

        packet, clear = run(
            "Key Vault Contributor",
            RolePermissions(actions=("Microsoft.KeyVault/*", "Microsoft.Resources/deployments/*")),
        )
        self.assertIsNone(packet)
        self.assertIn("g-ada-etl-host", clear)

        packet, _clear = run(
            "ETL Operator",
            RolePermissions(actions=("Microsoft.Compute/virtualMachines/runCommand/action",)),
        )
        self.assertIsNotNone(packet)

        packet, _clear = run(
            "Virtual Machine Administrator Login",
            RolePermissions(data_actions=("Microsoft.Compute/virtualMachines/loginAsAdmin/action",)),
        )
        self.assertEqual(packet.evidence.get("via"), "login")
        self.assertIn("request a token", packet.summary)

        packet, _clear = run(
            "User Access Administrator",
            RolePermissions(actions=("*/read", "Microsoft.Authorization/*")),
            condition="@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ...",
        )
        self.assertEqual(packet.evidence.get("via"), "assign_roles")
        self.assertIn("write role assignments", packet.summary)
        self.assertIn("did not evaluate", packet.summary)

        packet, _clear = run(
            "Contributor",
            RolePermissions(actions=("*",), not_actions=("Microsoft.Authorization/*/Write",)),
        )
        self.assertIsNotNone(packet)
        self.assertNotIn("via", packet.evidence)

        packet, clear = run("Reader", RolePermissions(actions=("*/read",)))
        self.assertIsNone(packet)

    def test_a_deny_assignment_closes_the_path_unless_it_excludes_the_person(self) -> None:
        from dataclasses import replace

        from ztagent.azure import deny_rule
        from ztagent.models import EVERYONE

        def with_deny(**props):
            graph = contoso()
            rule = deny_rule({"id": "deny-1", "properties": {"scope": "r-etl-host", **props}}, "r-etl-host")
            host = graph.resource("r-etl-host")
            graph.resources[host.id] = replace(host, denies=() if rule is None else (rule,))
            return {item.id for item in assess(graph).packets}

        everyone = {"permissions": [{"actions": ["*"]}], "principals": [{"id": EVERYONE}]}
        self.assertNotIn("managed_identity_use:p-ada:p-etl", with_deny(**everyone))
        self.assertIn(
            "managed_identity_use:p-ada:p-etl",
            with_deny(**everyone, excludePrincipals=[{"id": "p-ada"}]),
        )
        self.assertIn(
            "managed_identity_use:p-ada:p-etl",
            with_deny(
                permissions=[{"actions": ["Microsoft.Compute/virtualMachines/write"]}],
                principals=[{"id": "p-ada"}],
            ),
        )
        self.assertIn(
            "managed_identity_use:p-ada:p-etl",
            with_deny(**{**everyone, "scope": "/subscriptions/s"}, doNotApplyToChildScopes=True),
        )

    def test_a_pim_role_is_clear_only_when_activation_needs_approval_or_mfa(self) -> None:
        from dataclasses import replace

        from ztagent.azure import mark_activations

        def eligible(**settings):
            graph = contoso()
            grant = graph.grants["g-ada-etl-host"]
            graph.grants[grant.id] = replace(grant, standing=False, pim="eligible", **settings)
            return assess(graph)

        guarded = eligible(activation_controls=("mfa", "justification"), activation_read=True)
        self.assertNotIn("managed_identity_use:p-ada:p-etl", {item.id for item in guarded.packets})
        clear = {path.grant_id: path for path in guarded.clear_paths}
        self.assertFalse(clear["g-ada-etl-host"].standing)
        self.assertEqual(clear["g-ada-etl-host"].activation,
            "activation requires MFA and a justification; PIM can accept a sign-in from earlier in the session",
        )

        loose = eligible(activation_controls=("justification",), activation_read=True, activation_max="8 hours")
        packet = next(item for item in loose.packets if item.id == "managed_identity_use:p-ada:p-etl")
        self.assertIn("is eligible in PIM for Contributor", packet.summary)
        self.assertIn("Activation needs no approval or MFA, only a justification.", packet.summary)
        self.assertIn("up to 8 hours", packet.summary)
        self.assertEqual(packet.evidence["activation"], "unguarded")
        self.assertTrue(packet.action.startswith("Require approval or MFA to activate Contributor"))
        self.assertNotIn("g-ada-etl-host", [path.grant_id for path in loose.clear_paths])
        self.assertIn("managed_identity_use:p-ada:p-etl", packet.side_effects.closes)

        unread = eligible()
        packet = next(item for item in unread.packets if item.id == "managed_identity_use:p-ada:p-etl")
        self.assertIn("PIM activation settings for this role were not read", packet.summary)
        self.assertEqual(packet.evidence["activation"], "unread")

        activated = contoso()
        mark_activations(
            activated,
            [
                {
                    "properties": {
                        "assignmentType": "Activated",
                        "originRoleAssignmentId": "g-ada-etl-host",
                        "endDateTime": "2026-12-28T09:00:00Z",
                    }
                }
            ],
        )
        marked = activated.grants["g-ada-etl-host"]
        self.assertEqual((marked.standing, marked.pim), (False, "activated"))
        packet = next(item for item in assess(activated).packets if item.id == "managed_identity_use:p-ada:p-etl")
        self.assertIn("activated in PIM until 2026-12-28T09:00:00Z", packet.summary)
        activated.grants[marked.id] = replace(marked, activation_controls=("approval",), activation_read=True)
        self.assertNotIn("managed_identity_use:p-ada:p-etl", {item.id for item in assess(activated).packets})

    def test_pim_settings_are_parsed_from_the_role_management_policy(self) -> None:
        from ztagent.azure import activation_policy, policy_rules

        assignments = [
            {
                "properties": {
                    "roleDefinitionId": "/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/AAA",
                    "policyId": "/subscriptions/s/providers/Microsoft.Authorization/roleManagementPolicies/p1",
                    "effectiveRules": [
                        {
                            "id": "Approval_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyApprovalRule",
                            "setting": {"isApprovalRequired": False},
                        },
                        {
                            "id": "Enablement_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyEnablementRule",
                            "enabledRules": ["Justification", "MultiFactorAuthentication"],
                        },
                        {
                            "id": "Expiration_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyExpirationRule",
                            "maximumDuration": "PT8H",
                        },
                    ],
                }
            }
        ]
        rules, policy_id = policy_rules(assignments, "/providers/Microsoft.Authorization/roleDefinitions/aaa")
        self.assertTrue(policy_id.endswith("/p1"))
        self.assertEqual(activation_policy(rules), (("mfa", "justification"), "8 hours", ""))
        self.assertEqual(policy_rules(assignments, "/providers/x/roleDefinitions/bbb"), (None, ""))
        self.assertEqual(
            activation_policy(
                [
                    {"id": "approval_enduser_assignment", "setting": {"isApprovalRequired": True}},
                    {"id": "AuthenticationContext_EndUser_Assignment", "isEnabled": True, "claimValue": "c1"},
                ]
            ),
            (("approval", "authentication_context"), "", "c1"),
        )

    def test_pim_settings_that_fail_to_read_leave_the_role_unread(self) -> None:
        from dataclasses import replace
        from unittest import mock

        from ztagent import azure
        from ztagent.connectors import ConnectorError

        graph = contoso()
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, standing=False, pim="eligible", role_definition_id="/x/roleDefinitions/r1")
        with mock.patch.object(azure, "_arm_values", side_effect=ConnectorError("403")):
            azure.read_activation_policies(graph, "token")
        self.assertFalse(graph.grants[grant.id].activation_read)

        rules = [{"id": "Approval_EndUser_Assignment", "setting": {"isApprovalRequired": True}}]
        with mock.patch.object(
            azure,
            "_arm_values",
            return_value=[{"properties": {"roleDefinitionId": "/y/roleDefinitions/R1", "policyId": "/p"}}],
        ), mock.patch.object(azure, "_arm", return_value={"properties": {"effectiveRules": rules}}) as arm:
            azure.read_activation_policies(graph, "token")
        self.assertEqual(arm.call_args.args[2], "/p?api-version=2020-10-01")
        read = graph.grants[grant.id]
        self.assertEqual((read.activation_read, read.activation_controls), (True, ("approval",)))

    def test_a_pim_setting_change_names_the_others_who_hold_the_role(self) -> None:
        from dataclasses import replace

        graph = contoso()
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, standing=False, pim="eligible", activation_read=True)
        graph.add_principal(Principal(id="u-ben", name="Ben Ortiz", kind=PrincipalKind.HUMAN))
        graph.add_grant(
            replace(graph.grants[grant.id], id="g-ben-etl-host", principal_id="u-ben")
        )
        packet = next(
            item for item in assess(graph).packets if item.id == "managed_identity_use:p-ada:p-etl"
        )
        self.assertIn("PIM settings apply to the role at a scope", packet.side_effects.wider_scope)
        self.assertIn("also applies to Ben Ortiz", packet.side_effects.wider_scope)
        self.assertIn("managed_identity_use:u-ben:p-etl", packet.side_effects.closes)

    def test_an_entra_role_that_activates_without_approval_ranks(self) -> None:
        from dataclasses import replace

        graph = contoso()
        clear = {path.grant_id: path for path in assess(graph).clear_paths}
        self.assertEqual(clear["g-ada-ga"].activation, "activation requires approval, MFA and a justification")
        grant = graph.grants["g-ada-ga"]
        graph.grants[grant.id] = replace(grant, activation_controls=("justification",))
        packet = next(item for item in assess(graph).packets if item.id == "unguarded_activation:g-ada-ga")
        self.assertEqual(packet.title, "Privileged role can be activated without approval or MFA")
        self.assertTrue(packet.ai_reachable)
        self.assertIn("unguarded_activation:g-ada-ga", packet.side_effects.closes)

    def test_group_members_are_ranked_once_membership_is_read(self) -> None:
        from dataclasses import replace

        from ztagent.connectors import apply_group_members

        graph = contoso()
        graph.grants.pop("g-ada-etl-host")
        graph.add_principal(Principal(id="g-ops", name="g-ops", kind=PrincipalKind.GROUP, members_read=False))
        graph.add_grant(Grant("g-ops-etl-host", "g-ops", "r-etl-host", "Contributor", Mechanism.GROUP, standing=True))
        apply_group_members(
            graph,
            "g-ops",
            "ETL Operators",
            [
                {"id": "p-ada", "@odata.type": "#microsoft.graph.user"},
                {"id": "u-ben", "@odata.type": "#microsoft.graph.user", "displayName": "Ben Ortiz"},
                {"id": "g-nested", "@odata.type": "#microsoft.graph.group"},
            ],
        )
        packets = {item.id: item for item in assess(graph).packets}
        # The nested group is another way in until the map reads who can join it.
        self.assertIn("managed_identity_group_unread:g-ops-etl-host:p-etl", packets)
        ada = packets["managed_identity_use:p-ada:p-etl"]
        self.assertIn("managed_identity_use:u-ben:p-etl", packets)
        self.assertIn("through the group ETL Operators", ada.summary)
        self.assertEqual(ada.evidence.get("group_id"), "g-ops")
        self.assertIn("including Ben Ortiz", ada.side_effects.wider_scope)
        self.assertEqual(graph.principals["g-ops"].nested_ids, ("g-nested",))
        self.assertNotIn("g-nested", graph.principals["g-ops"].member_ids)
        graph.principals["g-nested"] = replace(graph.principals["g-nested"], members_read=True)
        packets = {item.id for item in assess(graph).packets}
        self.assertNotIn("managed_identity_group_unread:g-ops-etl-host:p-etl", packets)

    def test_a_read_action_does_not_run_the_azure_resource(self) -> None:
        from dataclasses import replace

        from ztagent.rules import can_run_azure_resource

        self.assertFalse(can_run_azure_resource("Microsoft.Compute/virtualMachines/read/action"))
        self.assertTrue(can_run_azure_resource("Microsoft.Compute/virtualMachines/start/action"))
        graph = contoso()
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, permission="Microsoft.Compute/virtualMachines/read/action")
        packets = {item.id: item for item in assess(graph).packets}
        self.assertNotIn("managed_identity_use:p-ada:p-etl", packets)

    def test_a_second_owner_is_ranked(self) -> None:
        from dataclasses import replace

        graph = contoso()
        graph.add_principal(
            Principal(
                id="p-lee",
                name="Lee Chen",
                kind=PrincipalKind.HUMAN,
                strong_auth=True,
                attested=True,
            )
        )
        vendor = graph.principal("p-vendor")
        graph.principals[vendor.id] = replace(vendor, owner_ids=("p-ada", "p-lee"))
        packets = {item.id: item for item in assess(graph).packets}
        self.assertIn("owner_can_add_credential:p-ada:p-vendor", packets)
        self.assertIn("owner_can_add_credential:p-lee:p-vendor", packets)

    def test_user_assigned_attach_is_ranked_when_azure_was_read(self) -> None:
        graph = contoso()
        graph.add_principal(
            Principal(
                id="p-uai",
                name="Shared ETL identity",
                kind=PrincipalKind.WORKLOAD,
                attested=True,
                host_resource_id="r-etl-host",
                host_resource_ids=("r-etl-host",),
                identity_scope="user",
                identity_resource_id="r-uai",
                rbac_read=True,
            )
        )
        graph.add_resource(Resource("r-uai", "Shared ETL identity", ResourceKind.APP, Sensitivity.MODERATE))
        graph.add_resource(Resource("r-other-vm", "Build VM", ResourceKind.APP, Sensitivity.MODERATE))
        graph.add_grant(
            Grant(
                "g-uai-ledger",
                "p-uai",
                "r-ledger",
                "Files.Read.Selected",
                Mechanism.OAUTH_CONSENT,
                standing=True,
            )
        )
        graph.add_grant(
            Grant(
                "g-chris-assign",
                "p-chris",
                "r-uai",
                "Managed Identity Operator",
                Mechanism.GROUP,
                standing=True,
            )
        )
        graph.add_grant(
            Grant(
                "g-chris-vm",
                "p-chris",
                "r-other-vm",
                "Contributor",
                Mechanism.GROUP,
                standing=True,
            )
        )
        packets = {item.id: item for item in assess(graph).packets}
        packet = packets["managed_identity_attach:p-chris:p-uai"]
        self.assertIn("attach", packet.summary)
        self.assertIn("run code", packet.title)

    def test_unread_azure_rbac_stays_a_finding(self) -> None:
        from dataclasses import replace

        graph = contoso()
        etl = graph.principal("p-etl")
        graph.principals[etl.id] = replace(etl, rbac_read=False)
        result = assess(graph)
        packets = {item.id: item for item in result.packets}
        finding = packets["managed_identity_rbac_unread:p-etl"]
        self.assertIn("did not read who can write", finding.summary)
        self.assertNotIn("g-etl-ledger", [path.grant_id for path in result.clear_paths])

    def test_reader_on_the_azure_resource_does_not_use_the_identity(self) -> None:
        from dataclasses import replace

        graph = contoso()
        grant = graph.grants["g-ada-etl-host"]
        graph.grants[grant.id] = replace(grant, permission="Reader")
        packets = {item.id: item for item in assess(graph).packets}
        self.assertNotIn("managed_identity_use:p-ada:p-etl", packets)
        self.assertNotIn("managed_identity_host_unread:p-etl", packets)

    def test_managed_identity_is_ranked_by_the_azure_resource(self) -> None:
        packets = {item.id: item for item in assess(contoso()).packets}
        self.assertNotIn("owner_can_add_credential:p-ada:p-etl", packets)
        packet = packets["managed_identity_use:p-ada:p-etl"]
        self.assertEqual(packet.disposition, Disposition.WATCH)
        self.assertEqual(packet.score, 56)
        self.assertIn("managed identity", packet.summary)
        self.assertIn("cannot add a secret", packet.summary)
        self.assertIn("Azure resource", packet.action)
        self.assertNotIn("add a secret", packet.action)
        self.assertTrue(packet.ai_reachable)

    def test_owner_credential_path_does_not_need_an_active_role(self) -> None:
        packet = next(
            item
            for item in assess(contoso()).packets
            if item.id == "owner_can_add_credential:p-ada:p-vendor"
        )
        self.assertTrue(packet.ai_reachable)
        self.assertIn("does not require a directory role", packet.summary)
        self.assertIn("owner_credential", [name for name, _points in packet.factors])
        names = [path.grant_id for path in assess(contoso()).clear_paths]
        self.assertIn("g-ada-ga", names)

    def test_live_secret_is_not_auto_disabled(self) -> None:
        packets = {packet.id: packet for packet in assess(contoso()).packets}
        self.assertEqual(packets["stale_secret:p-legacy"].disposition, Disposition.APPROVE)
        self.assertIn("Rotate", packets["stale_secret:p-legacy"].action)
        self.assertEqual(packets["stale_secret:p-webhook"].disposition, Disposition.AUTO)
        self.assertIn("Disable the credential", packets["stale_secret:p-webhook"].action)

    def test_new_broad_consent_stays_on_approve(self) -> None:
        graph = _graph(
            _human(kind=PrincipalKind.SERVICE_PRINCIPAL, owner_id="p-ada", created_days_ago=3),
            _data(),
            _grant(
                permission="Files.ReadWrite.All",
                mechanism=Mechanism.OAUTH_CONSENT,
                standing=True,
                created_days_ago=3,
                last_used_days=None,
            ),
        )
        packets = {packet.rule_id: packet for packet in assess(graph).packets}
        self.assertEqual(packets["broad_data_consent"].disposition, Disposition.APPROVE)
        self.assertNotIn("stale_secret", packets)

    def test_cold_window_boundary_for_broad_consent(self) -> None:
        def disposition(created: int, last_used: int | None) -> Disposition:
            graph = _graph(
                _human(kind=PrincipalKind.HUMAN, created_days_ago=created, last_used_days=last_used),
                _data(Sensitivity.CRITICAL),
                _grant(
                    permission="Directory.ReadWrite.All",
                    mechanism=Mechanism.OAUTH_CONSENT,
                    standing=True,
                    created_days_ago=created,
                    last_used_days=last_used,
                ),
            )
            packet = next(item for item in assess(graph).packets if item.rule_id == "broad_data_consent")
            return packet.disposition

        self.assertEqual(disposition(90, 90), Disposition.AUTO)
        self.assertEqual(disposition(90, 89), Disposition.APPROVE)
        self.assertEqual(disposition(89, 90), Disposition.APPROVE)
        self.assertEqual(disposition(400, None), Disposition.APPROVE)

    def test_drift_window_suppresses_duplicate_broad_rule(self) -> None:
        def rules(created: int) -> set[str]:
            graph = _graph(
                _human(
                    kind=PrincipalKind.AI_AGENT,
                    owner_id="p-ada",
                    attested=True,
                    strong_auth=True,
                    created_days_ago=created,
                ),
                _data(),
                _grant(
                    permission="Sites.ReadWrite.All",
                    mechanism=Mechanism.AGENT_TOOL,
                    standing=True,
                    created_days_ago=created,
                    last_used_days=0,
                ),
            )
            return {packet.rule_id for packet in assess(graph).packets}

        self.assertEqual(rules(7), {"fresh_broad_agent_tool"})
        self.assertEqual(rules(8), {"broad_data_consent"})

    def test_agent_delegation_suppresses_broad_consent_on_the_same_grant(self) -> None:
        graph = _graph(
            _human(
                kind=PrincipalKind.AI_AGENT,
                owner_id="p-ada",
                uses_human_delegation=True,
                created_days_ago=1,
            ),
            _data(Sensitivity.CRITICAL),
            _grant(
                permission="Files.ReadWrite.All",
                mechanism=Mechanism.DELEGATED_USER,
                standing=True,
                created_days_ago=1,
                last_used_days=0,
            ),
        )
        rules = {packet.rule_id for packet in assess(graph).packets}
        self.assertIn("agent_as_human", rules)
        self.assertNotIn("broad_data_consent", rules)

    def test_just_in_time_admin_is_clear(self) -> None:
        graph = _graph(
            _human(),
            _data(Sensitivity.CRITICAL, ResourceKind.DIRECTORY_ROLE),
            _grant(
                permission="Global Administrator",
                mechanism=Mechanism.DIRECTORY_ROLE,
                standing=False,
                created_days_ago=30,
                last_used_days=1,
            ),
        )
        result = assess(graph)
        self.assertEqual(result.packets, ())
        self.assertEqual([path.grant_id for path in result.clear_paths], ["g1"])

    def test_live_standing_admin_is_approve(self) -> None:
        graph = _graph(
            _human(last_used_days=1, created_days_ago=200),
            _data(Sensitivity.CRITICAL, ResourceKind.DIRECTORY_ROLE),
            _grant(
                permission="Global Administrator",
                mechanism=Mechanism.DIRECTORY_ROLE,
                standing=True,
                created_days_ago=200,
                last_used_days=1,
            ),
        )
        packet = assess(graph).packets[0]
        self.assertEqual(packet.rule_id, "standing_privileged_role")
        self.assertEqual(packet.disposition, Disposition.APPROVE)
        self.assertIn("just-in-time", packet.action)

    def test_young_ownerless_sensitive_principal_is_watch(self) -> None:
        graph = _graph(
            _human(
                kind=PrincipalKind.SERVICE_PRINCIPAL,
                owner_id=None,
                strong_auth=False,
                attested=False,
                created_days_ago=3,
                last_used_days=0,
            ),
            _data(),
            _grant(
                permission="Mail.Read",
                mechanism=Mechanism.OAUTH_CONSENT,
                standing=True,
                created_days_ago=3,
                last_used_days=0,
            ),
        )
        packets = {packet.rule_id: packet for packet in assess(graph).packets}
        self.assertEqual(packets["unowned_principal"].disposition, Disposition.WATCH)
        self.assertEqual(packets["broad_data_consent"].disposition, Disposition.APPROVE)

    def test_expired_flag_is_the_control_not_the_date_string(self) -> None:
        quiet = _graph(
            _human(),
            _data(Sensitivity.LOW),
            _grant(
                exception=AccessException("old text", "p-ada", "2000-01-01", expired=False),
            ),
        )
        self.assertEqual(assess(quiet).packets, ())

        expired = _graph(
            _human(),
            _data(Sensitivity.LOW),
            _grant(
                exception=AccessException("old text", "p-ada", "2000-01-01", expired=True),
            ),
        )
        packet = assess(expired).packets[0]
        self.assertEqual(packet.rule_id, "expired_exception")
        self.assertEqual(packet.disposition, Disposition.AUTO)
        self.assertEqual(packet.evidence["auto_because"], "expired_exception")

    def test_unattested_person_on_a_group_grant_is_not_ai_reachable(self) -> None:
        graph = _graph(
            _human(attested=False, kind=PrincipalKind.HUMAN),
            _data(),
            _grant(permission="User.Read", mechanism=Mechanism.GROUP, standing=True),
        )
        packet = assess(graph).packets[0]
        self.assertEqual(packet.rule_id, "unattested_sensitive_access")
        self.assertFalse(packet.ai_reachable)

    def test_unattested_device_is_approve(self) -> None:
        graph = _graph(
            _human(kind=PrincipalKind.DEVICE, attested=False, strong_auth=False, name="Plant kiosk"),
            _data(),
            _grant(permission="User.Read", mechanism=Mechanism.GROUP, standing=True),
        )
        packet = assess(graph).packets[0]
        self.assertEqual(packet.disposition, Disposition.APPROVE)
        self.assertIn("attestation", packet.action)

    def test_duplicate_ids_are_rejected(self) -> None:
        graph = TrustGraph("unit")
        graph.add_principal(_human())
        with self.assertRaises(ValueError):
            graph.add_principal(_human())
        graph.add_resource(_data())
        graph.add_grant(_grant())
        with self.assertRaises(ValueError):
            graph.add_grant(_grant())

    def test_unknown_principal_is_rejected(self) -> None:
        graph = TrustGraph("unit")
        graph.add_resource(_data())
        with self.assertRaises(KeyError):
            graph.add_grant(_grant())


class ReportTests(unittest.TestCase):
    def test_assess_waits_for_the_assessor(self) -> None:
        ledger = self._ledger()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(["--ledger", str(ledger), "assess"])
        text = buffer.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("not authorized to rank", text)
        self.assertIn("cartographer:map", text)
        self.assertNotIn("Finance close workbook", text)

    def test_cli_json_is_read_only_after_authorization(self) -> None:
        ledger = self._ledger()
        self._authorize_ranking(ledger)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(["--ledger", str(ledger), "assess", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["mode"], "read-only")
        self.assertEqual(payload["estate"], "Contoso demo")
        self.assertEqual(payload["charter"]["cold_days"], 90)
        self.assertTrue(all(packet["executed"] is False for packet in payload["packets"]))
        self.assertGreater(payload["packets"][0]["score"], payload["packets"][3]["score"])
        self.assertIn("rollback", payload["packets"][0])
        self.assertEqual(payload["packets"][0]["agent"], "registrar")
        self.assertEqual(payload["packets"][0]["authorization"], "pending")

    def test_graph_waits_for_the_cartographer(self) -> None:
        ledger = self._ledger()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(["--ledger", str(ledger), "graph"])
        self.assertEqual(code, 1)
        self.assertIn("not authorized to publish", buffer.getvalue())

    def _ledger(self) -> Path:
        return self.ledger

    def setUp(self) -> None:
        import tempfile

        self._temporary = tempfile.TemporaryDirectory()
        self.ledger = Path(self._temporary.name) / "audit.jsonl"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _authorize_ranking(self, ledger: Path) -> None:
        for request_id in ("cartographer:map", "assessor:rank"):
            with redirect_stdout(io.StringIO()):
                code = main(["--ledger", str(ledger), "authorize", request_id, "--by", "Ada Lopez"])
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
