"""Signing in as other people, weakening what guards a role, registration owners, locks, and other APIs."""

from __future__ import annotations

import json
import os
import unittest
from dataclasses import replace
from unittest import mock

from test_groups import MEMBER, OWNER, add_group, add_step, ranked
from test_powers import ASSIGNS, CREDENTIALS, UNIT, add_role, add_target, small

from ztagent import connectors, entra
from ztagent.connectors import ConnectorError, locks_credentials
from ztagent.estate import graph_from_dict, graph_to_dict
from ztagent.models import (
    AccessPolicy,
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    ResourceKind,
    Sensitivity,
)
from ztagent.rules import credential_owners, map_read_gaps
from ztagent.sideeffects import apply_fix
from ztagent.writeback import _graph_write

APPS = "permission_to_credentials:g-app-perm"
USERS = "permission_to_users:g-app-perm"
SETTINGS = "permission_to_settings:g-app-perm"
ROLE_USERS = "permission_to_users:g-role"
OWNS = "owner_can_add_credential:u-ben:p-tier"
PASSWORDS = "User-PasswordProfile.ReadWrite.All"
METHODS = "UserAuthenticationMethod.ReadWrite.All"
CRITICAL = ("sensitivity:critical", 40)


def with_cara(graph, role="", **fields):
    """Cara Diaz, who holds Owner on Production, or an Entra role."""

    graph.add_principal(Principal(id="u-cara", name="Cara Diaz", kind=PrincipalKind.HUMAN))
    if role:
        return add_role(graph, "u-cara", role, grant_id="g-cara", **fields)
    graph.add_resource(Resource("r-sub", "Production", ResourceKind.APP, Sensitivity.CRITICAL))
    graph.add_grant(Grant("g-cara", "u-cara", "r-sub", "Owner", Mechanism.GROUP, **fields))
    return graph


class UserTests(unittest.TestCase):
    def test_a_role_that_resets_passwords_is_worth_what_the_person_holds(self) -> None:
        for name in ("User Administrator", "Helpdesk Administrator", "Password Administrator", "Security Operator"):
            graph = add_role(with_cara(small()), "u-ben", name)
            packets, clear = ranked(graph)
            packet = packets[ROLE_USERS]
            self.assertEqual(packet.disposition.value, "approve", name)
            self.assertIn("reset the password of users who hold no protected role", packet.summary)
            self.assertIn("reaches Cara Diaz (Owner on Production)", packet.summary)
            self.assertIn(CRITICAL, packet.factors)
            self.assertNotIn("g-role", clear)
            self.assertNotIn(ROLE_USERS, ranked(apply_fix(graph, packet))[0])

    def test_a_standing_role_protects_a_person(self) -> None:
        cases = (
            ("Helpdesk Administrator", "Global Administrator", False),
            ("User Administrator", "Global Administrator", False),
            ("User Administrator", "Security Reader", False),
            ("User Administrator", "Groups Administrator", True),
            ("Helpdesk Administrator", "Groups Administrator", False),
            ("Security Operator", "Directory Readers", False),
            # It can also change which identity provider a domain trusts.
            ("Security Administrator", "Directory Readers", True),
            ("Privileged Authentication Administrator", "Global Administrator", True),
        )
        for holder, target, open_ in cases:
            graph = add_role(with_cara(small(), target), "u-ben", holder)
            graph.add_resource(Resource("r-sub", "Production", ResourceKind.APP, Sensitivity.CRITICAL))
            graph.add_grant(Grant("g-sub", "u-cara", "r-sub", "Owner", Mechanism.GROUP))
            packet = ranked(graph)[0].get(ROLE_USERS)
            self.assertEqual(packet is not None and "Cara Diaz" in packet.summary, open_, (holder, target))

    def test_an_eligible_role_does_not_protect_a_person(self) -> None:
        graph = add_role(with_cara(small(), "Global Administrator", pim="eligible"), "u-ben", "Helpdesk Administrator")
        packet = ranked(graph)[0][ROLE_USERS]
        self.assertIn("Cara Diaz (Global Administrator)", packet.summary)
        self.assertIn(CRITICAL, packet.factors)

    def test_a_role_assignable_group_protects_its_members_and_owners(self) -> None:
        for inside in (MEMBER, OWNER):
            graph = add_role(with_cara(small(PASSWORDS)), "u-ben", "Helpdesk Administrator")
            members = ("u-cara",) if inside == MEMBER else ()
            add_group(graph, "g-tier", "Tier 0", member_ids=members, locks=("role_assignable",))
            if inside == OWNER:
                add_step(graph, "g-tier", "u-cara", OWNER, pim="")
            packets, _ = ranked(graph)
            self.assertNotIn("Cara Diaz", packets[ROLE_USERS].summary)
            self.assertIn("Cara Diaz", packets[USERS].summary)

    def test_scope_and_restricted_units_decide(self) -> None:
        for scope, locks, covers, open_ in (
            ("", (), (), True),
            ("", ("restricted",), (), False),
            (UNIT, (), ("u-cara",), True),
            (UNIT, ("restricted",), ("u-cara",), True),
            (UNIT, (), ("u-other",), False),
        ):
            graph = with_cara(small())
            graph.principals["u-cara"] = replace(graph.principals["u-cara"], locks=locks)
            add_role(graph, "u-ben", "Helpdesk Administrator", scope, applies_to=covers)
            packet = ranked(graph)[0][ROLE_USERS]
            self.assertEqual("Cara Diaz" in packet.summary, open_, (scope, locks, covers))
        graph = with_cara(small(PASSWORDS))
        graph.principals["u-cara"] = replace(graph.principals["u-cara"], locks=("restricted",))
        self.assertEqual(ranked(graph)[0][USERS].disposition.value, "watch")

    def test_a_permission_reaches_any_user(self) -> None:
        for permission in (PASSWORDS, METHODS, "UserAuthMethod-TAP.ReadWrite.All"):
            graph = with_cara(small(permission), "Global Administrator")
            packets, clear = ranked(graph)
            self.assertIn("Cara Diaz (Global Administrator)", packets[USERS].summary)
            self.assertNotIn("g-app-perm", clear)
            self.assertNotIn(USERS, ranked(apply_fix(graph, packets[USERS]))[0])
        graph = with_cara(small("Directory.ReadWrite.All"), "Global Administrator")
        self.assertNotIn(USERS, ranked(graph)[0])

    def test_mfa_alone_does_not_hold_against_someone_who_can_add_a_method(self) -> None:
        for controls, by_password, by_method in (((), True, True), (("mfa",), False, True), (("approval", "mfa"), False, False)):
            for permission, open_ in ((PASSWORDS, by_password), (METHODS, by_method)):
                graph = with_cara(small(permission), "Global Administrator", pim="eligible", activation_controls=controls)
                packet = ranked(graph)[0][USERS]
                self.assertEqual("Cara Diaz" in packet.summary, open_, (permission, controls))
        # The same holds for an authentication context whose policy asks for MFA and nothing else.
        for asks, open_ in (("MFA", True), ("a compliant device", False)):
            graph = with_cara(
                small(METHODS),
                "Global Administrator",
                pim="eligible",
                activation_controls=("authentication_context",),
                activation_context="c1",
            )
            graph.access_policies = (AccessPolicy("p", "Admin step-up", "enabled", ("c1",), ("All",), asks=asks, strength="strong"),)
            self.assertEqual("Cara Diaz" in ranked(graph)[0][USERS].summary, open_, asks)

    def test_federation_reaches_people_and_says_what_was_not_read(self) -> None:
        for name in ("Domain Name Administrator", "External Identity Provider Administrator"):
            packet = ranked(add_role(with_cara(small(), "Global Administrator"), "u-ben", name))[0][ROLE_USERS]
            self.assertIn("change which identity provider a domain trusts", packet.summary)
            self.assertIn("does not read which domain each user is in", packet.summary)
            self.assertNotIn("administrative unit", packet.action)

    def test_a_person_counts_for_groups_and_applications_they_control(self) -> None:
        graph = with_cara(small(PASSWORDS))
        graph.grants.pop("g-cara")
        add_target(graph)
        graph.principals["p-tier"] = replace(graph.principals["p-tier"], registration_id="reg", registration_owner_ids=("u-cara",))
        packet = ranked(graph)[0][USERS]
        self.assertIn(f"Cara Diaz ({ASSIGNS} on Microsoft Graph as an owner of Tier Bot)", packet.summary)
        self.assertIn(CRITICAL, packet.factors)
        graph = with_cara(small(PASSWORDS))
        graph.grants.pop("g-cara")
        add_group(graph, "g-sub", "Platform Team")
        add_step(graph, "g-sub", "u-cara", OWNER, pim="")
        graph.add_grant(Grant("g-owner", "g-sub", "r-sub", "Owner", Mechanism.GROUP))
        self.assertIn("Cara Diaz (Owner on Production through the group Platform Team)", ranked(graph)[0][USERS].summary)

    def test_what_the_holder_already_has_is_not_counted(self) -> None:
        graph = add_role(with_cara(small(), "User Administrator"), "u-ben", "User Administrator")
        self.assertNotIn(ROLE_USERS, ranked(graph)[0])
        graph = add_role(with_cara(small()), "u-ben", "Helpdesk Administrator")
        graph.add_grant(Grant("g-ben", "u-ben", "r-sub", "Owner", Mechanism.GROUP))
        self.assertEqual(ranked(graph)[0][ROLE_USERS].disposition.value, "watch")

    def test_guests_are_not_reset_here(self) -> None:
        graph = with_cara(small(PASSWORDS))
        graph.principals["u-cara"] = replace(graph.principals["u-cara"], kind=PrincipalKind.GUEST)
        self.assertNotIn("Cara Diaz", ranked(graph)[0][USERS].summary)


class SettingTests(unittest.TestCase):
    def guarded(self, permission, controls=("approval",), **fields):
        return with_cara(small(permission), "Global Administrator", pim="eligible", activation_controls=controls, **fields)

    def test_the_settings_that_keep_a_role_clear_are_not_clear_when_they_can_be_changed(self) -> None:
        self.assertIn("g-cara", ranked(self.guarded(""))[1])
        graph = self.guarded("RoleManagementPolicy.ReadWrite.Directory")
        packets, clear = ranked(graph)
        packet = packets[SETTINGS]
        self.assertEqual(packet.disposition.value, "approve")
        self.assertIn("those settings guard Global Administrator for Cara Diaz", packet.summary)
        self.assertIn("It does not get the access that way.", packet.summary)
        self.assertIn(CRITICAL, packet.factors)
        self.assertFalse({"g-cara", "g-app-perm"} & set(clear))
        after = ranked(apply_fix(graph, packet))
        self.assertNotIn(SETTINGS, after[0])
        self.assertIn("g-cara", after[1])

    def test_group_settings_guard_what_the_group_holds(self) -> None:
        for permission, open_ in (
            ("RoleManagementPolicy.ReadWrite.AzureADGroup", True),
            ("RoleManagementPolicy.ReadWrite.Directory", False),
        ):
            graph = with_cara(small(permission))
            graph.grants.pop("g-cara")
            add_group(graph, "g-sub", "Platform Team")
            graph.add_grant(Grant("g-owner", "g-sub", "r-sub", "Owner", Mechanism.GROUP))
            step = add_step(graph, "g-sub", "u-cara", controls=("approval",))
            packets, clear = ranked(graph)
            self.assertEqual(packets[SETTINGS].disposition.value, "approve" if open_ else "watch")
            self.assertEqual(step in clear, not open_)
            if open_:
                self.assertIn("Owner on Production through Platform Team for Cara Diaz", packets[SETTINGS].summary)

    def test_conditional_access_counts_only_when_a_context_is_the_only_guard(self) -> None:
        policy = AccessPolicy("p", "Admin step-up", "enabled", ("c1",), ("All",), asks="MFA", strength="strong")
        for controls, open_ in ((("authentication_context",), True), (("authentication_context", "approval"), False)):
            graph = self.guarded("Policy.ReadWrite.ConditionalAccess", controls, activation_context="c1")
            graph.access_policies = (policy,)
            packet = ranked(graph)[0][SETTINGS]
            self.assertEqual(packet.disposition.value, "approve" if open_ else "watch", controls)

    def test_a_person_with_the_role_is_ranked_too(self) -> None:
        graph = self.guarded("", ("authentication_context",), activation_context="c1")
        graph.access_policies = (AccessPolicy("p", "Admin step-up", "enabled", ("c1",), ("All",), asks="MFA", strength="strong"),)
        add_role(graph, "u-ben", "Conditional Access Administrator")
        self.assertIn("Cara Diaz", ranked(graph)[0]["permission_to_settings:g-role"].summary)


class RegistrationTests(unittest.TestCase):
    def target(self, permission="", **fields):
        graph = add_target(small(permission))
        graph.principals["p-tier"] = replace(graph.principals["p-tier"], registration_id="reg-1", **fields)
        return graph

    def test_an_owner_of_the_registration_can_add_a_credential(self) -> None:
        graph = self.target(registration_owner_ids=("u-ben",))
        packets, _ = ranked(graph)
        self.assertIn("Ben Ortiz owns the app registration of Tier Bot.", packets[OWNS].summary)
        self.assertEqual(packets[OWNS].evidence["owner_of"], "registration")
        self.assertNotIn("unowned_principal:p-tier", packets)
        self.assertNotIn(OWNS, ranked(apply_fix(graph, packets[OWNS]))[0])

    def test_a_lock_stops_the_service_principal_owner_and_not_the_registration_owner(self) -> None:
        for locks, instance, registration, open_ in (
            (("credentials",), ("u-ben",), (), False),
            (("credentials",), (), ("u-ben",), True),
            (("agent",), ("u-ben",), (), False),
            (("agent",), (), ("u-ben",), True),
            ((), ("u-ben",), (), True),
        ):
            graph = self.target(owner_ids=instance, registration_owner_ids=registration, locks=locks)
            self.assertEqual(OWNS in ranked(graph)[0], open_, (locks, instance, registration))
            self.assertEqual(bool(credential_owners(graph.principals["p-tier"])), open_)

    def test_a_lock_does_not_stop_a_permission_that_changes_the_registration(self) -> None:
        desk = {"powers": ("instance_credentials",)}
        for locks, by_registration, by_instance in (
            ((), True, True),
            (("credentials",), True, False),
            (("elsewhere",), True, True),
            (("agent",), False, False),
        ):
            packet = ranked(self.target(CREDENTIALS, locks=locks))[0][APPS]
            self.assertEqual("Tier Bot" in packet.summary, by_registration, locks)
            graph = add_role(self.target(locks=locks), "u-ben", "Desk", **desk)
            packet = ranked(graph)[0]["permission_to_credentials:g-role"]
            self.assertEqual("Tier Bot" in packet.summary, by_instance, locks)
        self.assertIn("cannot read whether the publisher locked", ranked(self.target(CREDENTIALS, locks=("elsewhere",)))[0][APPS].summary)

    def test_an_agent_identity_is_reached_through_its_blueprint(self) -> None:
        packet = ranked(self.target("AgentIdentityBlueprint.AddRemoveCreds.All", locks=("agent",)))[0][APPS]
        self.assertIn("any agent identity blueprint and sign in as its agent identities", packet.summary)
        self.assertIn("Tier Bot", packet.summary)
        self.assertNotIn("Tier Bot", ranked(self.target("AgentIdentityBlueprint.AddRemoveCreds.All"))[0][APPS].summary)

    def test_the_live_write_removes_the_owner_from_what_they_own(self) -> None:
        names = ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET")
        instance, registration = "/servicePrincipals/p-tier/owners/u-ben/$ref", "/applications/reg-1/owners/u-ben/$ref"
        for fields, expected in (
            ({"owner_ids": ("u-ben",)}, [instance]),
            ({"registration_owner_ids": ("u-ben",)}, [registration]),
            ({"owner_ids": ("u-ben",), "registration_owner_ids": ("u-ben",)}, [instance, registration]),
        ):
            packet = ranked(self.target(**fields))[0][OWNS]
            raw = {"principal_id": packet.principal_id, "evidence": packet.evidence}
            with (
                mock.patch.dict(os.environ, {name: "x" for name in names}),
                mock.patch("ztagent.writeback._graph_delete") as deleted,
            ):
                _graph_write(packet.rule_id, raw, packet.principal_id)
            self.assertEqual([call.args[0] for call in deleted.call_args_list], expected)


class ApiTests(unittest.TestCase):
    def api(self, graph, *roles):
        graph.add_principal(Principal(id="p-exo", name="Exchange Online", kind=PrincipalKind.SERVICE_PRINCIPAL, app_roles=roles))
        return graph

    def test_a_permission_can_give_itself_access_to_another_api(self) -> None:
        graph = self.api(small(CREDENTIALS), "Calendars.Read", "full_access_as_app")
        packet = ranked(graph)[0][APPS]
        self.assertEqual(packet.disposition.value, "approve")
        self.assertIn("any API except Microsoft Graph, such as full_access_as_app on Exchange Online", packet.summary)
        self.assertIn(("sensitivity:high", 25), packet.factors)
        self.assertEqual(ranked(self.api(small(CREDENTIALS), "Calendars.Read"))[0][APPS].disposition.value, "watch")

    def test_a_role_that_only_assigns_permissions_is_ranked_for_it(self) -> None:
        graph = self.api(add_role(small(), "u-ben", "Directory Writers"), "full_access_as_app")
        packet = ranked(graph)[0]["permission_to_app_roles:g-role"]
        self.assertIn("full_access_as_app on Exchange Online. An application they own", packet.summary)
        self.assertNotIn(packet.id, ranked(apply_fix(graph, packet))[0])
        self.assertNotIn("permission_to_app_roles:g-role", ranked(add_role(small(), "u-ben", "Directory Writers"))[0])

    def test_directory_write_does_not_assign_permissions(self) -> None:
        packets, _ = ranked(self.api(small("Directory.ReadWrite.All"), "full_access_as_app"))
        self.assertFalse([item for item in packets.values() if "full_access_as_app" in item.summary])


class ReadTests(unittest.TestCase):
    def read(self, **changed):
        rows = {
            "/users?": [{"id": "u-ben", "displayName": "Ben Ortiz", "isManagementRestricted": True}],
            "/servicePrincipals?": [
                {"id": "sp-1", "appId": "APP-1", "displayName": "Payroll", "appRoles": [
                    {"value": "Pay.All", "allowedMemberTypes": ["Application"], "isEnabled": True},
                    {"value": "Pay.Own", "allowedMemberTypes": ["User"], "isEnabled": True},
                ]},
                {"id": "sp-2", "appId": "app-2", "displayName": "Vendor"},
                {"id": "sp-3", "appId": "app-3", "displayName": "Helper"},
                {"id": "sp-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph",
                 "appRoles": [{"id": "r", "value": "Mail.Read", "allowedMemberTypes": ["Application"]}]},
            ],
            "/microsoft.graph.agentIdentity?": [{"id": "sp-3", "agentIdentityBlueprintId": "BP"}],
            "/applications?": [
                {"id": "reg-1", "appId": "app-1", "servicePrincipalLockConfiguration": {"isEnabled": True, "allProperties": True}},
                {"id": "reg-bp", "appId": "bp"},
            ],
            "/applications/reg-1/owners": [{"id": "u-ben"}, {"id": "unknown"}],
            "/applications/reg-bp/owners": [{"id": "sp-1"}],
            **changed,
        }

        def listed(_token, path, version="v1.0"):
            value = next((value for key, value in rows.items() if key in path), [])
            if isinstance(value, Exception):
                raise value
            return value

        with (
            mock.patch.object(connectors, "_graph_token", return_value="t"),
            mock.patch.object(connectors, "_graph_list", side_effect=listed),
        ):
            return connectors._read_graph()

    def test_registrations_owners_and_locks_are_read(self) -> None:
        graph = self.read()
        payroll, vendor, helper = (graph.principals[item] for item in ("sp-1", "sp-2", "sp-3"))
        self.assertEqual((payroll.registration_id, payroll.registration_owner_ids), ("reg-1", ("u-ben",)))
        self.assertEqual((payroll.locks, payroll.app_roles), (("credentials",), ("Pay.All",)))
        self.assertEqual(vendor.locks, ("elsewhere",))
        self.assertEqual((helper.locks, helper.registration_owner_ids), (("agent",), ("sp-1",)))
        self.assertEqual(graph.principals["sp-graph"].app_roles, ())
        self.assertEqual(graph.principals["u-ben"].locks, ("restricted",))

    def test_a_failed_read_is_a_gap_and_not_a_lock(self) -> None:
        failed = ConnectorError("403")
        graph = self.read(**{"/microsoft.graph.agentIdentity?": failed, "/applications?": failed})
        self.assertEqual(graph.principals["sp-2"].locks, ())
        gaps = map_read_gaps(graph)
        self.assertIn("App registrations and their owners were not read.", gaps)
        self.assertIn("Agent identity blueprints were not read.", gaps)
        graph = self.read(**{"/applications/reg-1/owners": failed})
        self.assertIn("Payroll: the owners of its app registration were not read.", map_read_gaps(graph))

    def test_only_a_lock_on_sign_in_credentials_counts(self) -> None:
        for raw, locked in (
            (None, False),
            ({"isEnabled": False, "allProperties": True}, False),
            ({"isEnabled": True, "tokenEncryptionKeyId": True}, False),
            ({"isEnabled": True, "credentialsWithUsageSign": True}, False),
            ({"isEnabled": True, "credentialsWithUsageVerify": True}, True),
        ):
            self.assertEqual(locks_credentials(raw), locked, raw)

    def test_a_scoped_password_role_reads_the_people_in_its_unit(self) -> None:
        graph = add_role(small(), "u-ben", "Helpdesk Administrator", UNIT)

        def listed(_token, path, version="v1.0"):
            return [{"id": "u-cara"}] if "/members/microsoft.graph.user" in path else [{"id": "wrong"}]

        with mock.patch.object(connectors, "_graph_list", side_effect=listed):
            entra._read_role_scopes(graph, "t")
        self.assertEqual(graph.grants["g-role"].applies_to, ("u-cara",))

    def test_the_new_fields_survive_the_audit_log(self) -> None:
        graph = self.read()
        self.assertEqual(graph_from_dict(json.loads(json.dumps(graph_to_dict(graph)))), graph)


if __name__ == "__main__":
    unittest.main()
