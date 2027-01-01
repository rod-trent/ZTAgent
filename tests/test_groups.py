"""People who can get into a group that holds access: PIM for Groups, owners, and nested groups."""

from __future__ import annotations

import json
import os
import unittest
from dataclasses import replace
from unittest import mock

from ztagent import connectors, entra
from ztagent.conditional import access_policy
from ztagent.connectors import ConnectorError
from ztagent.demo import contoso
from ztagent.engine import assess
from ztagent.estate import graph_from_dict, graph_to_dict
from ztagent.groups import MEMBER, OWNER, group_resource
from ztagent.models import (
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    ResourceKind,
    Sensitivity,
    TrustGraph,
)
from ztagent.rules import map_read_gaps
from ztagent.sideeffects import apply_fix
from ztagent.writeback import _graph_write

USE = "managed_identity_use:p-ada:p-etl"
UNREAD = "managed_identity_group_unread:g-ops-etl-host:p-etl"
ROLE = "group_path_to_role:p-ada:g-t0-ga"


def add_group(graph, group_id, name, **fields):
    graph.add_principal(Principal(id=group_id, name=name, kind=PrincipalKind.GROUP, **fields))
    graph.add_resource(Resource(group_resource(group_id), name, ResourceKind.GROUP, Sensitivity.MODERATE))


def add_step(graph, group_id, holder, permission=MEMBER, pim="eligible", controls=(), read=True, context=""):
    grant = Grant(
        f"{holder}>{group_id}:{permission}:{pim}",
        holder,
        group_resource(group_id),
        permission,
        Mechanism.GROUP,
        standing=not pim,
        pim=pim,
        role_definition_id="owner" if permission == OWNER else "member",
        activation_read=read and bool(pim),
        activation_controls=controls,
        activation_context=context,
    )
    graph.add_grant(grant)
    return grant.id


LEGACY = "g-legacy-dir"
WRITE_USE = "managed_identity_use:p-app:p-etl"


def contoso_alone():
    """Contoso without Legacy Sync's Directory.ReadWrite.All, which opens any group a test adds."""

    graph = contoso()
    graph.grants.pop(LEGACY)
    return graph


def add_app(graph, permission="", mechanism=Mechanism.OAUTH_CONSENT, kind=PrincipalKind.SERVICE_PRINCIPAL):
    """Deploy Bot, with one permission on Microsoft Graph."""

    graph.add_principal(Principal(id="p-app", name="Deploy Bot", kind=kind, owner_id="u-ben"))
    graph.add_resource(Resource("r-msgraph", "Microsoft Graph", ResourceKind.APP, Sensitivity.MODERATE))
    if permission:
        graph.add_grant(Grant("g-app-perm", "p-app", "r-msgraph", permission, mechanism, standing=True))
    return graph


def azure_group(**fields):
    """ETL Operators holds Contributor on the resource that runs Nightly ETL, and has no active member."""

    graph = contoso_alone()
    graph.grants.pop("g-ada-etl-host")
    graph.add_principal(Principal(id="u-ben", name="Ben Ortiz", kind=PrincipalKind.HUMAN))
    add_group(graph, "g-ops", "ETL Operators", **fields)
    graph.add_grant(Grant("g-ops-etl-host", "g-ops", "r-etl-host", "Contributor", Mechanism.GROUP, standing=True))
    return graph


def role_group(**fields):
    """Tier 0 holds standing Global Administrator."""

    graph = contoso_alone()
    graph.grants.pop("g-ada-ga")
    graph.add_principal(Principal(id="u-ben", name="Ben Ortiz", kind=PrincipalKind.HUMAN))
    add_group(graph, "g-t0", "Tier 0", **fields)
    graph.add_grant(
        Grant("g-t0-ga", "g-t0", "r-ga", "Global Administrator", Mechanism.DIRECTORY_ROLE, standing=True)
    )
    return graph


def ranked(graph):
    result = assess(graph)
    return {item.id: item for item in result.packets}, {item.grant_id: item for item in result.clear_paths}


class AzureGroupTests(unittest.TestCase):
    def test_an_eligible_member_is_ranked_through_the_group(self) -> None:
        graph = azure_group()
        step = add_step(graph, "g-ops", "p-ada")
        packets, clear = ranked(graph)
        packet = packets[USE]
        self.assertIn("Ada Lopez is eligible in PIM to join ETL Operators.", packet.summary)
        self.assertIn("Activation needs no approval or MFA", packet.summary)
        self.assertIn("The group ETL Operators has standing Contributor on", packet.summary)
        self.assertTrue(packet.action.startswith("Require approval or MFA to activate membership of ETL Operators"))
        self.assertNotIn(step, clear)
        self.assertNotIn("g-ops-etl-host", clear)
        self.assertIn(USE, packet.side_effects.closes)
        self.assertNotIn(("standing", 12), packet.factors)

    def test_a_guard_on_either_step_clears_the_path(self) -> None:
        for control in ("approval", "mfa"):
            graph = azure_group()
            step = add_step(graph, "g-ops", "p-ada", controls=(control,))
            packets, clear = ranked(graph)
            self.assertNotIn(USE, packets)
            self.assertIn("activation requires", clear[step].activation)
            self.assertEqual(clear["g-ops-etl-host"].activation, "held by a group with no active members")
        graph = azure_group()
        add_step(graph, "g-ops", "p-ada")
        role = graph.grants["g-ops-etl-host"]
        graph.grants[role.id] = replace(
            role, standing=False, pim="eligible", activation_read=True, activation_controls=("approval",)
        )
        self.assertNotIn(USE, ranked(graph)[0])
        graph.grants[role.id] = replace(graph.grants[role.id], activation_controls=("justification",))
        packet = ranked(graph)[0][USE]
        self.assertIn("The group ETL Operators is eligible in PIM for Contributor", packet.summary)
        self.assertTrue(packet.action.startswith("Require approval or MFA to activate Contributor on"))

    def test_unread_settings_and_unenforced_contexts_do_not_guard(self) -> None:
        graph = azure_group()
        add_step(graph, "g-ops", "p-ada", read=False)
        packet = ranked(graph)[0][USE]
        self.assertIn("PIM activation settings for membership of ETL Operators were not read", packet.summary)
        self.assertEqual(packet.evidence["activation"], "unread")
        raw = {
            "id": "ca",
            "displayName": "PIM",
            "state": "enabled",
            "conditions": {
                "applications": {"includeAuthenticationContextClassReferences": ["c1"]},
                "users": {"includeUsers": ["All"], "excludeUsers": ["u-ben"]},
            },
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
        }
        graph = azure_group()
        for person in ("p-ada", "u-ben"):
            add_step(graph, "g-ops", person, controls=("authentication_context",), context="c1")
        graph.access_policies = (access_policy(raw),)
        packets, _ = ranked(graph)
        self.assertNotIn(USE, packets)
        self.assertIn('"PIM" excludes Ben Ortiz', packets["managed_identity_use:u-ben:p-etl"].summary)

    def test_owners_are_ranked(self) -> None:
        graph = azure_group()
        step = add_step(graph, "g-ops", "p-ada", OWNER, pim="")
        packets, clear = ranked(graph)
        packet = packets[USE]
        self.assertIn("Ada Lopez owns ETL Operators, and an owner can add members.", packet.summary)
        self.assertTrue(packet.action.startswith("Remove Ada Lopez as an owner of ETL Operators."))
        self.assertIn(("standing", 12), packet.factors)
        self.assertNotIn(step, clear)
        after = apply_fix(graph, packet)
        self.assertNotIn(step, after.grants)
        self.assertTrue(after.grants["g-ops-etl-host"].standing)
        graph = azure_group()
        add_step(graph, "g-ops", "p-ada", OWNER)
        self.assertIn("is eligible in PIM to own ETL Operators", ranked(graph)[0][USE].summary)

    def test_each_member_of_an_eligible_group_is_ranked(self) -> None:
        graph = azure_group()
        add_group(graph, "g-help", "Help Desk", member_ids=("p-ada", "u-ben"))
        add_step(graph, "g-ops", "g-help")
        packets, _ = ranked(graph)
        self.assertIn("managed_identity_use:u-ben:p-etl", packets)
        self.assertIn(
            "Ada Lopez is a member of Help Desk. Help Desk is eligible in PIM to join ETL Operators.",
            packets[USE].summary,
        )
        self.assertIn("the group Help Desk's eligibility", packets[USE].action)

    def test_steps_chain_through_nested_groups_and_cycles_end(self) -> None:
        graph = azure_group(nested_ids=("g-night",))
        add_group(graph, "g-night", "Night Shift")
        add_group(graph, "g-help", "Help Desk")
        add_step(graph, "g-help", "p-ada")
        add_step(graph, "g-night", "g-help")
        add_step(graph, "g-help", "g-ops")
        summary = ranked(graph)[0][USE].summary
        self.assertIn("Ada Lopez is eligible in PIM to join Help Desk.", summary)
        self.assertIn("Help Desk is eligible in PIM to join Night Shift.", summary)
        self.assertIn("Night Shift is inside ETL Operators.", summary)
        step = graph.grants[f"p-ada>g-help:{MEMBER}:eligible"]
        graph.grants[step.id] = replace(step, activation_controls=("approval",))
        self.assertNotIn(USE, ranked(graph)[0])

    def test_a_deny_on_the_joined_group_closes_the_path(self) -> None:
        graph = azure_group()
        add_step(graph, "g-ops", "p-ada")
        with mock.patch.object(TrustGraph, "denied", autospec=True) as denied:
            denied.side_effect = lambda _graph, _resource, _person, _operation, _data=False, joined=(): "g-ops" in joined
            self.assertNotIn(USE, ranked(graph)[0])

    def test_a_failed_read_is_a_finding(self) -> None:
        graph = azure_group(access_unread=(entra.GROUP_ELIGIBLE_UNREAD,))
        packets, clear = ranked(graph)
        self.assertIn("did not read the eligible members and owners of ETL Operators", packets[UNREAD].summary)
        self.assertNotIn("g-ops-etl-host", clear)
        self.assertNotIn("g-etl-ledger", clear)
        self.assertIn(
            "ETL Operators: the eligible members and owners of ETL Operators were not read.", map_read_gaps(graph)
        )
        self.assertIn("The finding stays", packets[UNREAD].side_effects.summary)

    def test_a_group_with_other_access_stays_off_clear_paths_when_a_read_failed(self) -> None:
        graph = azure_group(access_unread=(entra.GROUP_OWNERS_UNREAD,))
        graph.add_grant(Grant("g-ops-wiki", "g-ops", "r-wiki", "Files.Read.Selected", Mechanism.GROUP, standing=True))
        self.assertNotIn("g-ops-wiki", ranked(graph)[1])

    def test_a_second_way_in_keeps_the_finding_and_is_not_listed_as_clear(self) -> None:
        graph = azure_group()
        member = add_step(graph, "g-ops", "p-ada")
        owner = add_step(graph, "g-ops", "p-ada", OWNER, pim="")
        packets, clear = ranked(graph)
        self.assertFalse({member, owner} & set(clear))
        self.assertIn("another path reaches the same access", packets[USE].side_effects.summary)
        after = apply_fix(graph, packets[USE])
        packets, _ = ranked(after)
        self.assertIn("owns ETL Operators", packets[USE].summary)
        self.assertNotIn(USE, ranked(apply_fix(after, packets[USE]))[0])

    def test_the_preview_names_everyone_the_group_setting_covers(self) -> None:
        graph = azure_group()
        add_step(graph, "g-ops", "p-ada")
        add_step(graph, "g-ops", "u-ben")
        effects = ranked(graph)[0][USE].side_effects
        self.assertIn("PIM settings for ETL Operators cover every eligible member", effects.wider_scope)
        self.assertIn("also applies to Ben Ortiz", effects.wider_scope)
        self.assertIn("managed_identity_use:u-ben:p-etl", effects.closes)

    def test_attaching_an_identity_through_a_group_is_ranked(self) -> None:
        graph = azure_group()
        graph.grants.pop("g-ops-etl-host")
        graph.principals["p-etl"] = replace(
            graph.principals["p-etl"], identity_scope="user", identity_resource_id="r-uai"
        )
        graph.add_resource(Resource("r-uai", "etl identity", ResourceKind.APP, Sensitivity.MODERATE))
        graph.add_resource(Resource("r-vm2", "spare vm", ResourceKind.APP, Sensitivity.MODERATE))
        graph.add_grant(Grant("g-assign", "g-ops", "r-uai", "Managed Identity Operator", Mechanism.GROUP, standing=True))
        graph.add_grant(Grant("g-run", "p-ada", "r-vm2", "Contributor", Mechanism.GROUP, standing=True))
        attach = "managed_identity_attach:p-ada:p-etl"
        self.assertNotIn(attach, ranked(graph)[0])
        add_step(graph, "g-ops", "p-ada")
        packets, clear = ranked(graph)
        self.assertIn("eligible in PIM to join ETL Operators", packets[attach].summary)
        self.assertIn("membership of ETL Operators", packets[attach].action)
        self.assertNotIn("g-run", clear)
        self.assertNotIn(attach, ranked(apply_fix(graph, packets[attach]))[0])

    def test_attaching_an_identity_ends_one_role_and_it_is_the_one_named(self) -> None:
        """Issue 2, from Julien Ly. The task said one or the other, and the write removed both."""

        names = ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET")
        role = "/providers/Microsoft.Authorization/roleAssignments/"
        assign, run = f"/subscriptions/s{role}assign", f"/subscriptions/s{role}run"
        attach = "managed_identity_attach:p-ada:p-etl"
        cases = (("", "", assign, "Managed Identity Operator"), ("", "eligible", run, "Contributor"),
                 ("eligible", "", assign, "Managed Identity Operator"))
        for assign_pim, run_pim, changed, permission in cases:
            with self.subTest(assign=assign_pim, run=run_pim):
                graph = azure_group()
                graph.grants.pop("g-ops-etl-host")
                graph.principals["p-etl"] = replace(
                    graph.principals["p-etl"], identity_scope="user", identity_resource_id="r-uai"
                )
                graph.add_resource(Resource("r-uai", "etl identity", ResourceKind.APP, Sensitivity.MODERATE))
                graph.add_resource(Resource("r-vm2", "spare vm", ResourceKind.APP, Sensitivity.MODERATE))
                for grant_id, where, what, pim in (
                    (assign, "r-uai", "Managed Identity Operator", assign_pim),
                    (run, "r-vm2", "Contributor", run_pim),
                ):
                    graph.add_grant(
                        Grant(grant_id, "p-ada", where, what, Mechanism.GROUP, standing=not pim, pim=pim, activation_read=bool(pim))
                    )
                packet = ranked(graph)[0][attach]
                self.assertIn(permission, packet.action.split(".")[0])
                self.assertIn(permission, packet.rollback)
                self.assertIn(attach, packet.side_effects.closes)
                after = apply_fix(graph, packet)
                self.assertEqual([item for item in (assign, run) if after.grants[item] != graph.grants[item]], [changed])
                raw = {"grant_id": packet.grant_id, "evidence": packet.evidence}
                with (
                    mock.patch.dict(os.environ, {name: "x" for name in names}),
                    mock.patch("ztagent.azure.azure_configured", return_value=True),
                    mock.patch("ztagent.azure.delete_role_assignment") as deleted,
                ):
                    _graph_write(packet.rule_id, raw, "p-ada")
                live = [] if assign_pim or run_pim else [mock.call(assign)]
                self.assertEqual(deleted.call_args_list, live)

    def test_a_live_write_leaves_the_group_and_its_assignment_alone(self) -> None:
        names = ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET")
        for permission, pim in ((MEMBER, "eligible"), (OWNER, "")):
            graph = azure_group()
            add_step(graph, "g-ops", "p-ada", permission, pim)
            packet = ranked(graph)[0][USE]
            raw = {"grant_id": "/subscriptions/s/x", "evidence": packet.evidence}
            with (
                mock.patch.dict(os.environ, {name: "x" for name in names}),
                mock.patch("ztagent.azure.azure_configured", return_value=True),
                mock.patch("ztagent.azure.delete_role_assignment") as deleted,
                mock.patch("ztagent.writeback._graph_delete") as removed,
            ):
                detail = _graph_write("managed_identity_use", raw, "p-ada")
            deleted.assert_not_called()
            removed.assert_not_called()
            self.assertIn("were not changed", detail)

    def test_the_group_steps_survive_the_audit_log(self) -> None:
        graph = azure_group(nested_ids=("g-x",), access_unread=("the owners",), fixed_membership=True, locks=("synced",))
        add_step(graph, "g-ops", "p-ada", controls=("mfa",))
        self.assertEqual(graph_from_dict(json.loads(json.dumps(graph_to_dict(graph)))), graph)


class RoleGroupTests(unittest.TestCase):
    def test_a_standing_role_is_judged_by_how_people_join(self) -> None:
        graph = role_group()
        add_step(graph, "g-t0", "p-ada", controls=("approval",))
        packets, clear = ranked(graph)
        self.assertNotIn("standing_privileged_role:g-t0-ga", packets)
        self.assertNotIn(ROLE, packets)
        self.assertIn("g-t0-ga", clear)
        graph = role_group()
        step = add_step(graph, "g-t0", "p-ada")
        packets, clear = ranked(graph)
        self.assertNotIn("standing_privileged_role:g-t0-ga", packets)
        self.assertIn("The group Tier 0 has standing Global Administrator.", packets[ROLE].summary)
        self.assertIn("membership of Tier 0", packets[ROLE].action)
        self.assertTrue(packets[ROLE].ai_reachable)
        self.assertFalse({step, "g-t0-ga"} & set(clear))
        self.assertNotIn(ROLE, ranked(apply_fix(graph, packets[ROLE]))[0])

    def test_active_members_keep_the_standing_finding(self) -> None:
        graph = role_group(member_ids=("u-ben",))
        add_step(graph, "g-t0", "p-ada", OWNER, pim="")
        packets, _ = ranked(graph)
        self.assertIn("standing_privileged_role:g-t0-ga", packets)
        self.assertIn("owns Tier 0", packets[ROLE].summary)
        self.assertNotIn("group_path_to_role:u-ben:g-t0-ga", packets)
        self.assertIn("standing_privileged_role:g-t0-ga", ranked(role_group())[0])

    def test_an_eligible_role_on_an_eligible_group_needs_one_guard(self) -> None:
        graph = role_group()
        add_step(graph, "g-t0", "p-ada")
        role = replace(graph.grants["g-t0-ga"], standing=False, pim="eligible", activation_read=True)
        graph.grants[role.id] = role
        packets, _ = ranked(graph)
        self.assertNotIn("unguarded_activation:g-t0-ga", packets)
        self.assertIn("Require approval or MFA to activate Global Administrator in PIM", packets[ROLE].action)
        graph.grants[role.id] = replace(role, activation_controls=("mfa",))
        self.assertNotIn(ROLE, ranked(graph)[0])

    def test_a_failed_read_on_a_privileged_group_is_a_finding(self) -> None:
        graph = role_group(access_unread=(entra.GROUP_ELIGIBLE_UNREAD,))
        role = replace(graph.grants["g-t0-ga"], standing=False, pim="eligible", activation_read=True)
        graph.grants[role.id] = replace(role, activation_controls=("authentication_context",), activation_context="c1")
        graph.access_policies = ()
        packets, clear = ranked(graph)
        self.assertIn("did not read the eligible members and owners of Tier 0", packets["role_group_unread:g-t0-ga"].summary)
        self.assertNotIn("g-t0-ga", clear)
        graph.grants[role.id] = replace(role, activation_controls=("approval",))
        packets, clear = ranked(graph)
        self.assertNotIn("role_group_unread:g-t0-ga", packets)
        self.assertIn("g-t0-ga", clear)


class ApplicationTests(unittest.TestCase):
    """Legacy Sync is an application. It signs in with a secret and cannot activate anything in PIM."""

    APP_USE = "managed_identity_use:p-legacy:p-etl"
    APP_ROLE = "group_path_to_role:p-legacy:g-t0-ga"

    def test_an_application_in_a_group_is_ranked(self) -> None:
        packet = ranked(azure_group(member_ids=("p-legacy",)))[0][self.APP_USE]
        self.assertTrue(packet.title.startswith("Application can use"))
        self.assertIn("Legacy Sync has standing Contributor on", packet.summary)
        self.assertIn("through the group ETL Operators", packet.summary)
        self.assertIn(self.APP_USE, packet.side_effects.closes)

    def test_an_application_that_owns_a_group_is_ranked(self) -> None:
        graph = azure_group()
        step = add_step(graph, "g-ops", "p-legacy", OWNER, pim="")
        packets, clear = ranked(graph)
        self.assertIn("Legacy Sync owns ETL Operators, and an owner can add members.", packets[self.APP_USE].summary)
        self.assertIn("Remove Legacy Sync as an owner of ETL Operators", packets[self.APP_USE].action)
        self.assertFalse({step, "g-ops-etl-host"} & set(clear))
        self.assertNotIn(self.APP_USE, ranked(apply_fix(graph, packets[self.APP_USE]))[0])

    def test_an_application_with_the_role_itself_is_ranked(self) -> None:
        graph = azure_group()
        graph.grants["g-ops-etl-host"] = replace(graph.grants["g-ops-etl-host"], principal_id="p-legacy")
        self.assertIn(self.APP_USE, ranked(graph)[0])

    def test_an_application_in_a_privileged_group_is_ranked_with_advice_it_can_use(self) -> None:
        graph = role_group(member_ids=("p-legacy",))
        packets, clear = ranked(graph)
        packet = packets[self.APP_ROLE]
        self.assertEqual(packet.title, "Application holds a privileged role through a group")
        self.assertIn("Legacy Sync is a member of Tier 0.", packet.summary)
        self.assertIn("Remove Legacy Sync from Tier 0", packet.action)
        self.assertIn("cannot activate a role in PIM", packet.action)
        self.assertNotIn("standing_privileged_role:g-t0-ga", packets)
        self.assertNotIn("g-t0-ga", clear)
        after = apply_fix(graph, packet)
        self.assertEqual(after.principals["g-t0"].member_ids, ())
        self.assertTrue(after.grants["g-t0-ga"].standing)
        self.assertNotIn(self.APP_ROLE, ranked(after)[0])

    def test_the_standing_role_advice_names_an_application_beside_people(self) -> None:
        packets, _ = ranked(role_group(member_ids=("p-ada", "p-legacy")))
        self.assertIn("first give Legacy Sync", packets["standing_privileged_role:g-t0-ga"].action)
        self.assertIn(self.APP_ROLE, packets)
        graph = role_group()
        graph.grants["g-t0-ga"] = replace(graph.grants["g-t0-ga"], principal_id="p-legacy")
        action = ranked(graph)[0]["standing_privileged_role:g-t0-ga"].action
        self.assertNotIn("just-in-time", action)
        self.assertIn("An application cannot activate a role in PIM.", action)

    def test_eligible_access_does_not_reach_an_application(self) -> None:
        graph = role_group(member_ids=("p-legacy",))
        role = replace(graph.grants["g-t0-ga"], standing=False, pim="eligible", activation_read=True)
        graph.grants[role.id] = role
        self.assertNotIn(self.APP_ROLE, ranked(graph)[0])
        graph = role_group()
        add_group(graph, "g-help", "Help Desk", member_ids=("p-legacy", "p-ada"))
        add_step(graph, "g-t0", "g-help")
        packets, _ = ranked(graph)
        self.assertNotIn(self.APP_ROLE, packets)
        self.assertIn(ROLE, packets)

    def test_a_policy_for_people_is_not_checked_against_an_application(self) -> None:
        graph = role_group(member_ids=("p-ada", "p-legacy"))
        role = replace(graph.grants["g-t0-ga"], standing=False, pim="eligible", activation_read=True)
        graph.grants[role.id] = replace(
            role, activation_controls=("authentication_context",), activation_context="c1"
        )
        raw = {
            "id": "ca",
            "displayName": "PIM",
            "state": "enabled",
            "conditions": {
                "applications": {"includeAuthenticationContextClassReferences": ["c1"]},
                "users": {"includeUsers": ["p-ada"]},
            },
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
        }
        graph.access_policies = (access_policy(raw),)
        self.assertIn("g-t0-ga", ranked(graph)[1])

    def test_an_owner_of_the_application_reaches_what_its_group_holds(self) -> None:
        for own_step in (False, True):
            graph = role_group(member_ids=() if own_step else ("p-app",))
            graph.add_principal(
                Principal(id="p-app", name="Deploy Bot", kind=PrincipalKind.SERVICE_PRINCIPAL, owner_id="u-ben")
            )
            if own_step:
                add_step(graph, "g-t0", "p-app", OWNER, pim="")
            packet = ranked(graph)[0]["owner_can_add_credential:u-ben:p-app"]
            verb = "can reach" if own_step else "holds"
            self.assertIn(f"which {verb} Global Administrator on", packet.summary)
            self.assertIn("through the group Tier 0", packet.summary)
            self.assertEqual(packet.disposition.value, "approve")

    def test_an_unowned_application_is_judged_by_what_its_group_holds(self) -> None:
        graph = role_group(member_ids=("p-app",))
        graph.add_principal(
            Principal(id="p-app", name="Deploy Bot", kind=PrincipalKind.SERVICE_PRINCIPAL, created_days_ago=100)
        )
        packet = ranked(graph)[0]["unowned_principal:p-app"]
        self.assertIn("can reach sensitive data", packet.action)
        self.assertIn("through the group Tier 0", packet.impact)

    def test_a_managed_identity_in_a_group_carries_its_access(self) -> None:
        graph = role_group(member_ids=("p-etl",))
        packets, clear = ranked(graph)
        self.assertIn("Nightly ETL holds Global Administrator on", packets[USE].summary)
        self.assertIn("through the group Tier 0", packets[USE].summary)
        self.assertEqual(packets[USE].disposition.value, "approve")
        self.assertIn("group_path_to_role:p-etl:g-t0-ga", packets)
        self.assertNotIn("g-t0-ga", clear)

    def test_an_identity_is_ranked_for_what_the_person_does_not_already_hold(self) -> None:
        graph = azure_group(member_ids=("p-ada", "p-etl"))
        packets, _ = ranked(graph)
        self.assertNotIn("managed_identity_use:p-etl:p-etl", packets)
        self.assertIn("Nightly ETL holds Files.Read.Selected", packets[USE].summary)
        graph.add_resource(Resource("r-rg", "etl group", ResourceKind.APP, Sensitivity.HIGH))
        graph.resources["r-etl-host"] = replace(graph.resources["r-etl-host"], parent_id="r-rg")
        graph.grants["g-ops-etl-host"] = replace(graph.grants["g-ops-etl-host"], resource_id="r-rg")
        # Both hold Contributor on the resource group. Only the identity holds the ledger.
        self.assertIn("Nightly ETL holds Files.Read.Selected", ranked(graph)[0][USE].summary)
        graph.grants.pop("g-etl-ledger")
        self.assertNotIn(USE, ranked(graph)[0])

    def test_a_live_write_does_not_change_the_group(self) -> None:
        packet = ranked(role_group(member_ids=("p-legacy",)))[0][self.APP_ROLE]
        names = ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET")
        with (
            mock.patch.dict(os.environ, {name: "x" for name in names}),
            mock.patch("ztagent.writeback._graph_write_request") as request,
        ):
            detail = _graph_write("group_path_to_role", {"grant_id": "g", "evidence": packet.evidence}, "p-legacy")
        request.assert_not_called()
        self.assertIn("were not changed", detail)


class GraphPermissionTests(unittest.TestCase):
    """Deploy Bot holds one application permission on Microsoft Graph, and owns no group."""

    WRITERS = ("GroupMember.ReadWrite.All", "Group.ReadWrite.All", "Directory.ReadWrite.All")
    PIM_WRITERS = ("PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup", "PrivilegedAccess.ReadWrite.AzureADGroup")
    GROUPS = "permission_to_groups:g-app-perm"
    ROLES = "permission_to_role:g-app-perm"
    WRITE_ROLE = "group_path_to_role:p-app:g-t0-ga"

    def test_a_group_permission_reaches_what_the_group_holds(self) -> None:
        for permission in (*self.WRITERS, *self.PIM_WRITERS):
            graph = add_app(azure_group(), permission)
            packets, clear = ranked(graph)
            packet = packets[WRITE_USE]
            self.assertIn(f"Deploy Bot holds {permission}, which lets it change who is in ETL Operators.", packet.summary)
            self.assertIn("The group ETL Operators has standing Contributor on", packet.summary)
            self.assertTrue(packet.action.startswith(f"Remove {permission} from Deploy Bot."))
            self.assertFalse({"g-app-perm", "g-ops-etl-host"} & set(clear))
            self.assertNotIn(self.GROUPS, packets)
            after = apply_fix(graph, packet)
            self.assertNotIn("g-app-perm", after.grants)
            self.assertTrue(after.grants["g-ops-etl-host"].standing)
            self.assertNotIn(WRITE_USE, ranked(after)[0])

    def test_a_protected_group_stays_closed(self) -> None:
        closed = {
            "synced": (*self.WRITERS, *self.PIM_WRITERS),
            "restricted": (*self.WRITERS, *self.PIM_WRITERS),
            "role_assignable": self.WRITERS,
            "dynamic": ("GroupMember.ReadWrite.All", *self.PIM_WRITERS),
        }
        for lock, permissions in closed.items():
            for permission in (*self.WRITERS, *self.PIM_WRITERS):
                packets, _ = ranked(add_app(azure_group(locks=(lock,)), permission))
                self.assertEqual(WRITE_USE in packets, permission not in permissions, (lock, permission))

    def test_a_group_with_an_entra_role_opens_only_to_pim_permissions(self) -> None:
        for permission in self.WRITERS:
            self.assertNotIn(self.WRITE_ROLE, ranked(add_app(role_group(), permission))[0])
        for permission in self.PIM_WRITERS:
            packets, _ = ranked(add_app(role_group(), permission))
            self.assertIn(permission, packets[self.WRITE_ROLE].summary)
            # Nobody else joins the group through PIM, so the standing role stays a finding of its own.
            self.assertIn("standing_privileged_role:g-t0-ga", packets)
            self.assertEqual(packets[self.WRITE_ROLE].side_effects.opens, ())

    def test_a_delegated_or_other_permission_does_not_open_a_group(self) -> None:
        self.assertNotIn(WRITE_USE, ranked(add_app(azure_group(), self.WRITERS[0], Mechanism.DELEGATED_USER))[0])
        packets, _ = ranked(add_app(azure_group(), "GroupMember.Read.All"))
        self.assertFalse({WRITE_USE, self.GROUPS} & set(packets))

    def test_the_permission_opens_a_nested_and_an_eligible_group(self) -> None:
        graph = add_app(azure_group(nested_ids=("g-night",), locks=("restricted",)), self.WRITERS[0])
        add_group(graph, "g-night", "Night Shift")
        summary = ranked(graph)[0][WRITE_USE].summary
        self.assertIn("lets it change who is in Night Shift. Night Shift is inside ETL Operators.", summary)
        # Deploy Bot cannot activate, but a user it adds to Help Desk can.
        graph = add_app(role_group(), self.WRITERS[0])
        add_group(graph, "g-help", "Help Desk")
        step = add_step(graph, "g-t0", "g-help")
        packet = ranked(graph)[0][self.WRITE_ROLE]
        self.assertIn("change who is in Help Desk. Help Desk is eligible in PIM to join Tier 0.", packet.summary)
        self.assertTrue(packet.action.startswith("Remove GroupMember.ReadWrite.All from Deploy Bot."))
        graph.grants[step] = replace(graph.grants[step], activation_controls=("approval",))
        self.assertNotIn(self.WRITE_ROLE, ranked(graph)[0])

    def test_a_policy_guards_a_user_the_application_adds_only_when_it_covers_everyone(self) -> None:
        graph = add_app(azure_group(), self.WRITERS[0])
        graph.grants["g-ops-etl-host"] = replace(
            graph.grants["g-ops-etl-host"],
            standing=False,
            pim="eligible",
            activation_read=True,
            activation_controls=("authentication_context",),
            activation_context="c1",
        )
        raw = {
            "id": "ca",
            "displayName": "PIM",
            "state": "enabled",
            "conditions": {
                "applications": {"includeAuthenticationContextClassReferences": ["c1"]},
                "users": {"includeUsers": ["All"]},
            },
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
        }
        graph.access_policies = (access_policy(raw),)
        self.assertNotIn(WRITE_USE, ranked(graph)[0])
        raw["conditions"]["users"]["excludeUsers"] = ["u-ben"]
        graph.access_policies = (access_policy(raw),)
        packet = ranked(graph)[0][WRITE_USE]
        self.assertIn('cannot tell whether the policy "PIM" applies to every user', packet.summary)
        self.assertTrue(packet.action.startswith("Remove GroupMember.ReadWrite.All from Deploy Bot."))

    def test_access_no_other_finding_names_is_listed_once(self) -> None:
        graph = add_app(contoso_alone(), self.WRITERS[0])
        add_group(graph, "g-sub", "Platform Team")
        graph.add_resource(Resource("r-sub", "Production", ResourceKind.APP, Sensitivity.CRITICAL))
        graph.add_grant(Grant("g-sub-owner", "g-sub", "r-sub", "Owner", Mechanism.GROUP, standing=True))
        packets, clear = ranked(graph)
        packet = packets[self.GROUPS]
        self.assertEqual(packet.disposition.value, "approve")
        self.assertIn("reaches Owner on Production through the group Platform Team.", packet.summary)
        self.assertIn(("sensitivity:critical", 40), packet.factors)
        self.assertFalse({"g-app-perm", "g-sub-owner"} & set(clear))
        self.assertNotIn(self.GROUPS, ranked(apply_fix(graph, packet))[0])
        graph.resources["r-msgraph"] = replace(graph.resources["r-msgraph"], sensitivity=Sensitivity.HIGH)
        packets, _ = ranked(graph)
        self.assertIn(self.GROUPS, packets)
        self.assertNotIn("broad_data_consent:g-app-perm", packets)

    def test_a_group_permission_that_reaches_nothing_mapped_is_not_clear(self) -> None:
        packets, clear = ranked(add_app(contoso_alone(), self.WRITERS[0]))
        self.assertEqual(packets[self.GROUPS].disposition.value, "watch")
        self.assertIn("No group on this map gives it anything sensitive.", packets[self.GROUPS].summary)
        self.assertNotIn("g-app-perm", clear)

    def test_a_permission_that_hands_out_roles_is_ranked_as_critical(self) -> None:
        for permission in (
            "RoleManagement.ReadWrite.Directory",
            "RoleAssignmentSchedule.ReadWrite.Directory",
            "AppRoleAssignment.ReadWrite.All",
        ):
            graph = add_app(contoso_alone(), permission)
            packets, clear = ranked(graph)
            packet = packets[self.ROLES]
            self.assertIn("any Entra role", packet.summary)
            self.assertIn(("sensitivity:critical", 40), packet.factors)
            self.assertTrue(packet.ai_reachable)
            self.assertNotIn("g-app-perm", clear)
            self.assertNotIn("broad_data_consent:g-app-perm", packets)
            self.assertNotIn(self.ROLES, ranked(apply_fix(graph, packet))[0])
        graph = add_app(contoso_alone(), "RoleManagement.ReadWrite.Directory", Mechanism.DELEGATED_USER)
        self.assertNotIn(self.ROLES, ranked(graph)[0])

    def test_owners_and_identity_users_reach_the_permission(self) -> None:
        graph = add_app(role_group(), "RoleManagement.ReadWrite.Directory")
        packet = ranked(graph)[0]["owner_can_add_credential:u-ben:p-app"]
        self.assertIn("RoleManagement.ReadWrite.Directory", packet.summary)
        self.assertIn(("sensitivity:critical", 40), packet.factors)
        graph = add_app(contoso_alone())
        graph.add_grant(
            Grant("g-app-perm", "p-etl", "r-msgraph", "RoleManagement.ReadWrite.Directory", Mechanism.OAUTH_CONSENT, standing=True)
        )
        packets, _ = ranked(graph)
        self.assertIn("Nightly ETL holds RoleManagement.ReadWrite.Directory", packets[USE].summary)
        self.assertIn(self.ROLES, packets)
        graph = add_app(azure_group(), self.WRITERS[0])
        self.assertIn("owner_can_add_credential:u-ben:p-app", ranked(graph)[0])

    def test_a_permission_without_a_name_is_not_clear(self) -> None:
        for permission, known in (
            ("9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8", False),
            ("00000000-0000-0000-0000-000000000000", True),
        ):
            graph = add_app(contoso_alone(), permission)
            self.assertEqual("g-app-perm" in ranked(graph)[1], known)
            self.assertEqual(any("permission names on Microsoft Graph" in item for item in map_read_gaps(graph)), not known)

    def test_a_live_write_leaves_the_permission_alone(self) -> None:
        names = ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET")
        packets = {
            **ranked(add_app(azure_group(), self.WRITERS[0]))[0],
            **ranked(add_app(contoso_alone(), "RoleManagement.ReadWrite.Directory"))[0],
        }
        packets.update(ranked(add_app(contoso_alone(), self.WRITERS[0]))[0])
        for packet_id in (WRITE_USE, self.GROUPS, self.ROLES):
            packet = packets[packet_id]
            raw = {"grant_id": packet.grant_id, "evidence": packet.evidence}
            with (
                mock.patch.dict(os.environ, {name: "x" for name in names}),
                mock.patch("ztagent.writeback._graph_write_request") as request,
                mock.patch("ztagent.azure.delete_role_assignment") as deleted,
            ):
                detail = _graph_write(packet.rule_id, raw, "p-app")
            request.assert_not_called()
            deleted.assert_not_called()
            self.assertIn("not changed", detail)


def app(name):
    return {"@odata.type": "#microsoft.graph.servicePrincipal", "displayName": name}


def user(name):
    return {"@odata.type": "#microsoft.graph.user", "displayName": name}


class GroupReadTests(unittest.TestCase):
    def rows(self):
        group = "#microsoft.graph.group"
        rules = [
            {"id": "Approval_EndUser_Assignment", "setting": {"isApprovalRequired": False}},
            {"id": "Enablement_EndUser_Assignment", "enabledRules": ["Justification"]},
        ]
        approval = [{"id": "Approval_EndUser_Assignment", "setting": {"isApprovalRequired": True}}]
        return {
            "/groups/ops/transitiveMembers": [
                {"id": "chris", **user("Chris")},
                {"id": "dee", **user("Dee")},
                {"id": "night", "@odata.type": group, "displayName": "Night Shift"},
                {"id": "sync", **app("Legacy Sync")},
            ],
            "/groups/ops/members": [{"id": "chris"}, {"id": "night"}],
            "/groups/ops/owners": [{"id": "olga", **user("Olga")}, {"id": "bot", **app("Deploy Bot")}],
            "eligibilityScheduleInstances?$filter=groupId%20eq%20%27ops%27": [
                {"principalId": "ada", "accessId": "member", "principal": user("Ada")},
                {"principalId": "help", "accessId": "member", "principal": {"@odata.type": group, "displayName": "Help Desk"}},
                {"principalId": "eve", "accessId": "owner", "principal": user("Eve")},
            ],
            "assignmentScheduleInstances?$filter=groupId%20eq%20%27ops%27": [
                {"principalId": "chris", "accessId": "member", "assignmentType": "Assigned"},
            ],
            "/groups/night/members": [{"id": "dee"}],
            "/groups/night/transitiveMembers": [{"id": "dee", **user("Dee")}],
            "assignmentScheduleInstances?$filter=groupId%20eq%20%27night%27": [
                {
                    "principalId": "dee",
                    "accessId": "member",
                    "assignmentType": "Activated",
                    "endDateTime": "2026-12-28T18:00:00Z",
                    "principal": user("Dee"),
                },
            ],
            "/groups/help/transitiveMembers": [{"id": "hal", **user("Hal")}],
            "scopeId%20eq%20%27ops%27": [
                {"roleDefinitionId": "member", "policy": {"rules": rules}},
                {"roleDefinitionId": "owner", "policy": {"rules": approval}},
            ],
        }

    def read(self, rows, details=None):
        graph = TrustGraph("tenant")
        graph.add_principal(Principal(id="ops", name="ops", kind=PrincipalKind.GROUP, members_read=False))

        def listed(_token, path, version="v1.0"):
            self.assertNotIn(" ", path)
            if version == "beta" and "beta" in rows:
                raise rows["beta"]
            value = next((value for key, value in rows.items() if key in path), [])
            if isinstance(value, Exception):
                raise value
            if version == "v1.0" and ("Members" in path or "/owners" in path):
                # Graph v1.0 leaves service principals out and does not say so.
                return [row for row in value if not str(row.get("@odata.type")).endswith("servicePrincipal")]
            return value

        def got(_token, path):
            return {"displayName": path.split("/")[2].split("?")[0].title(), **(details or {})}

        with (
            mock.patch.object(connectors, "_graph_list", side_effect=listed) as calls,
            mock.patch.object(connectors, "_graph_get", side_effect=got),
        ):
            entra.read_groups(graph, "t")
        return graph, [call.args[1] for call in calls.call_args_list]

    def test_members_owners_eligibility_and_settings_are_read(self) -> None:
        graph, _ = self.read(self.rows())
        self.assertEqual(
            set(graph.grants),
            {
                "group-eligible-member/ops/ada",
                "group-eligible-member/ops/help",
                "group-eligible-owner/ops/eve",
                "group-active-owner/ops/olga",
                "group-active-owner/ops/bot",
                "group-activated-member/night/dee",
            },
        )
        self.assertEqual(graph.principals["help"].member_ids, ("hal",))
        self.assertEqual(graph.principals["ops"].nested_ids, ("night",))
        self.assertEqual(graph.principals["ops"].access_unread, ())
        self.assertEqual(graph.grants["group-eligible-member/ops/ada"].activation_controls, ("justification",))
        self.assertEqual(graph.grants["group-eligible-owner/ops/eve"].activation_controls, ("approval",))
        self.assertFalse(graph.grants["group-activated-member/night/dee"].activation_read)
        self.assertTrue(graph.grants["group-active-owner/ops/olga"].standing)

    def test_an_activated_member_is_not_an_active_member(self) -> None:
        graph, _ = self.read(self.rows())
        self.assertEqual(graph.principals["ops"].member_ids, ("chris", "sync"))
        self.assertEqual(graph.principals["night"].member_ids, ())
        self.assertEqual(graph.grants["group-activated-member/night/dee"].ends, "2026-12-28T18:00:00Z")
        rows = self.rows()
        rows["/groups/ops/members"] = [{"id": "chris"}, {"id": "dee"}, {"id": "night"}]
        self.assertIn("dee", self.read(rows)[0].principals["ops"].member_ids)
        rows["/groups/ops/members"] = ConnectorError("403")
        self.assertIn("dee", self.read(rows)[0].principals["ops"].member_ids)

    def test_failed_reads_are_kept_on_the_group(self) -> None:
        rows = {
            "eligibilityScheduleInstances": ConnectorError("403"),
            "assignmentScheduleInstances": ConnectorError("403"),
            "/owners": ConnectorError("403"),
        }
        graph, _ = self.read(rows)
        self.assertEqual(
            graph.principals["ops"].access_unread,
            (entra.GROUP_ELIGIBLE_UNREAD, entra.GROUP_OWNERS_UNREAD, entra.GROUP_APP_OWNERS_UNREAD),
        )
        self.assertIn("PIM activations for the group Ops were not read.", map_read_gaps(graph))

    def test_applications_come_from_the_beta_lists(self) -> None:
        graph, _ = self.read(self.rows())
        self.assertEqual(graph.principals["sync"].kind, PrincipalKind.SERVICE_PRINCIPAL)
        self.assertIn("sync", graph.principals["ops"].member_ids)
        self.assertTrue(graph.grants["group-active-owner/ops/bot"].standing)
        graph, _ = self.read({**self.rows(), "beta": ConnectorError("403")})
        self.assertNotIn("sync", graph.principals)
        self.assertEqual(
            graph.principals["ops"].access_unread,
            (entra.GROUP_APP_MEMBERS_UNREAD, entra.GROUP_APP_OWNERS_UNREAD),
        )

    def test_the_beta_read_uses_the_beta_endpoint(self) -> None:
        with mock.patch("ztagent.connectors.urllib.request.urlopen") as opened:
            opened.return_value.__enter__.return_value.read.return_value = b'{"value": []}'
            connectors._graph_list("t", "/groups/x/owners", version="beta")
            connectors._graph_list("t", "/groups/x/owners")
        urls = [call.args[0].full_url for call in opened.call_args_list]
        self.assertEqual(
            urls,
            ["https://graph.microsoft.com/beta/groups/x/owners", "https://graph.microsoft.com/v1.0/groups/x/owners"],
        )

    def test_an_eligible_person_graph_does_not_describe_is_recorded(self) -> None:
        rows = {"eligibilityScheduleInstances": [{"principalId": "ghost", "accessId": "member"}]}
        graph, _ = self.read(rows)
        self.assertEqual(graph.principals["ops"].access_unread, (entra.GROUP_UNRESOLVED,))

    def test_what_protects_the_group_is_read(self) -> None:
        for field, lock in (("isAssignableToRole", "role_assignable"), ("isManagementRestricted", "restricted")):
            graph, _ = self.read(self.rows(), {field: True})
            self.assertEqual(graph.principals["ops"].locks, (lock,))
            self.assertFalse(graph.principals["ops"].fixed_membership)
            self.assertIn(field, connectors._GROUP_FIELDS)
        self.assertEqual(self.read(self.rows(), {"isAssignableToRole": None})[0].principals["ops"].locks, ())

    def test_a_dynamic_or_synced_group_has_no_way_in_to_read(self) -> None:
        for details in ({"groupTypes": ["DynamicMembership"]}, {"onPremisesSyncEnabled": True}):
            graph, paths = self.read(self.rows(), details)
            self.assertTrue(graph.principals["ops"].fixed_membership)
            self.assertEqual(graph.grants, {})
            self.assertFalse(any("privilegedAccess" in path or "/owners" in path for path in paths))


if __name__ == "__main__":
    unittest.main()
