"""Ages the map reads, and what it says when it did not read an age or a last use."""

from __future__ import annotations

import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock
from urllib.parse import unquote

from test_groups import ranked

from ztagent import connectors, entra
from ztagent.azure import assignment_grant
from ztagent.connectors import ConnectorError, days_since
from ztagent.estate import graph_from_dict, graph_to_dict
from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph
from ztagent.rules import map_read_gaps
from ztagent.writeback import _graph_write

MICROSOFT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
CREDENTIALS = {"ZT_GRAPH_TENANT": "t", "ZT_GRAPH_CLIENT_ID": "c", "ZT_GRAPH_CLIENT_SECRET": "s"}
OWNER = "unowned_principal:p-app"
DIRECTORY = entra.entra_role_resource("ga", "/")
ROLE = "standing_privileged_role:g-role"


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ada_role(**fields):
    graph = TrustGraph("tenant")
    graph.add_principal(Principal(id="u-ada", name="Ada", kind=PrincipalKind.HUMAN))
    graph.add_resource(Resource(DIRECTORY, "Directory", ResourceKind.DIRECTORY_ROLE, Sensitivity.CRITICAL))
    graph.add_grant(Grant("g-role", "u-ada", DIRECTORY, "Global Administrator", Mechanism.DIRECTORY_ROLE, True, **fields))
    return graph


def app(owns=False, **fields):
    graph = TrustGraph("tenant")
    graph.add_principal(Principal(id="u-ada", name="Ada", kind=PrincipalKind.HUMAN))
    graph.add_principal(Principal(id="p-app", name="Payroll", kind=PrincipalKind.SERVICE_PRINCIPAL, **fields))
    if owns:
        graph.add_principal(Principal(id="p-two", name="Two", kind=PrincipalKind.SERVICE_PRINCIPAL, owner_id="u-ada"))
    graph.add_resource(Resource("mail", "Mail", ResourceKind.DATA, Sensitivity.CRITICAL))
    graph.add_grant(Grant("g-mail", "p-app", "mail", "Mail.Read", Mechanism.OAUTH_CONSENT, True, fields.get("created_days_ago")))
    return graph


class UnknownUseTests(unittest.TestCase):
    def test_a_role_is_unused_only_when_the_last_use_was_read(self) -> None:
        for age, used, expected in (
            (89, None, "approve"),
            (90, None, "approve"),
            (4000, None, "approve"),
            (90, 1, "approve"),
            (None, 200, "approve"),
            (90, 90, "auto"),
        ):
            packet = ranked(ada_role(created_days_ago=age, last_used_days=used))[0][ROLE]
            self.assertEqual(packet.disposition.value, expected, (age, used))
        packet = ranked(ada_role(created_days_ago=90))[0][ROLE]
        self.assertIn("the map has no record of its last use", packet.summary)
        self.assertNotIn("unused", packet.action)

    def test_an_unread_age_is_not_this_week(self) -> None:
        def drift(age):
            factors = ranked(app(created_days_ago=age))[0]["broad_data_consent:g-mail"].factors
            return [name for name, _ in factors if "drift" in name or "week" in name or "opened" in name]

        self.assertTrue(drift(0))
        self.assertFalse(drift(None))

    def test_an_old_secret_does_not_claim_use_it_did_not_read(self) -> None:
        packet = ranked(app(created_days_ago=400, secret_age_days=200))[0]["stale_secret:p-app"]
        self.assertEqual(packet.disposition.value, "approve")
        self.assertIn("did not read when it was last used", packet.action)
        self.assertNotIn("still in use", packet.action)


class OwnerTests(unittest.TestCase):
    def test_the_fourteen_days_end_and_an_unread_age_does_not_get_them(self) -> None:
        for age, expected in ((0, "watch"), (13, "watch"), (14, "approve"), (None, "approve")):
            self.assertEqual(ranked(app(created_days_ago=age))[0][OWNER].disposition.value, expected, age)
        self.assertIn("The map did not read how old it is", ranked(app())[0][OWNER].action)
        self.assertIn("The creation dates of Payroll were not read.", map_read_gaps(app()))

    def test_microsoft_needs_no_owner_for_its_own_application(self) -> None:
        packet = ranked(app(microsoft=True))[0]["broad_data_consent:g-mail"]
        self.assertFalse([name for name, _ in packet.factors if "owned" in name])
        self.assertNotIn(OWNER, ranked(app(microsoft=True))[0])

    def test_an_owner_is_proposed_only_when_the_estate_relies_on_them(self) -> None:
        named = ranked(app(owns=True, created_days_ago=30))[0][OWNER]
        self.assertEqual(named.evidence["proposed_person_id"], "u-ada")
        packet = ranked(app(created_days_ago=30))[0][OWNER]
        self.assertNotIn("proposed_person_id", packet.evidence)
        self.assertIn("an accountable person", packet.action)
        self.assertIn("does not assign anyone", packet.side_effects.summary)
        with (
            mock.patch.dict(os.environ, CREDENTIALS),
            mock.patch("ztagent.writeback._graph_write_request") as request,
        ):
            detail = _graph_write("unowned_principal", {"evidence": packet.evidence}, "p-app")
        request.assert_not_called()
        self.assertIn("no owner was assigned", detail)

    def test_a_task_to_narrow_a_permission_does_not_delete_it(self) -> None:
        with (
            mock.patch.dict(os.environ, CREDENTIALS),
            mock.patch("ztagent.writeback._graph_write_request") as request,
        ):
            detail = _graph_write("broad_data_consent", {"grant_id": "g", "recommendation": "approve"}, "p-app")
            request.assert_not_called()
            self.assertIn("was not changed", detail)
            _graph_write("broad_data_consent", {"grant_id": "g", "recommendation": "auto"}, "p-app")
            request.assert_called_once()


class ReadTests(unittest.TestCase):
    def read(self, dates=None):
        sps = [
            {"id": "sp-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "appOwnerOrganizationId": MICROSOFT.upper()},
            {"id": "sp-1", "appId": "a-1", "displayName": "Payroll", "appOwnerOrganizationId": "ours"},
        ]
        if dates is None:
            dates = [{"id": "sp-graph", "createdDateTime": ago(900)}, {"id": "sp-1", "createdDateTime": ago(20)}]
        secrets = [
            {"startDateTime": ago(700), "endDateTime": ago(5)},
            {"startDateTime": ago(120), "endDateTime": ago(-60)},
            {"startDateTime": ago(10), "endDateTime": ago(-300)},
        ]
        rows = {
            "/servicePrincipals?$select=id,createdDateTime": dates,
            "/servicePrincipals?": sps,
            "/users?": [{"id": "u-ada", "displayName": "Ada"}],
            "/applications?": [{"id": "r-1", "appId": "a-1", "createdDateTime": ago(40), "passwordCredentials": secrets}],
        }

        def listed(_token, path, version="v1.0"):
            value = next((value for key, value in rows.items() if path.startswith(key)), [])
            if isinstance(value, Exception):
                raise value
            return value

        with (
            mock.patch.object(connectors, "_graph_token", return_value="t"),
            mock.patch.object(connectors, "_graph_list", side_effect=listed),
        ):
            return connectors._read_graph()

    def test_applications_and_secrets_get_their_dates(self) -> None:
        graph = self.read()
        payroll, microsoft = graph.principals["sp-1"], graph.principals["sp-graph"]
        self.assertEqual((payroll.created_days_ago, payroll.secret_age_days, payroll.microsoft), (20, 120, False))
        self.assertEqual((microsoft.created_days_ago, microsoft.microsoft), (900, True))
        self.assertNotIn("unowned_principal:sp-graph", ranked(graph)[0])
        self.assertIn("unowned_principal:sp-1", ranked(graph)[0])
        self.assertEqual(graph_from_dict(json.loads(json.dumps(graph_to_dict(graph)))), graph)

    def test_the_registration_date_stands_in(self) -> None:
        for dates in (ConnectorError("400"), [], [{"id": "sp-1"}]):
            graph = self.read(dates)
            self.assertEqual(graph.principals["sp-1"].created_days_ago, 40)
            self.assertIsNone(graph.principals["sp-graph"].created_days_ago)

    def test_an_entra_role_gets_its_date_from_pim(self) -> None:
        graph = ada_role()
        role = {"principalId": "u-ada", "roleDefinitionId": "ga", "directoryScopeId": "/", "assignmentType": "Assigned"}
        for start, expected in ((None, None), (ago(90), 90)):
            entra.mark_role_activations(graph, [{**role, "startDateTime": start}])
            self.assertEqual(graph.grants["g-role"].created_days_ago, expected)
        self.assertEqual(ranked(graph)[0][ROLE].disposition.value, "approve")

    def test_an_azure_assignment_and_odd_dates(self) -> None:
        raw = {"id": "/a", "properties": {"principalId": "p", "scope": "/subscriptions/s", "createdOn": ago(33)}}
        self.assertEqual(assignment_grant(raw, "Reader").created_days_ago, 33)
        self.assertEqual(days_since(ago(3).replace("Z", ".1234567Z")), 3)
        self.assertEqual(days_since(ago(-3)), 0)
        for value in (None, "", "soon", "0001-01-01T00:00:00Z"):
            self.assertIsNone(days_since(value))


GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
OUTSIDE = "Add member to role outside of PIM (permanent)"


def added(days, activity=OUTSIDE, person="u-ada", role=GLOBAL_ADMIN, **extra):
    """The PIM event names the role as a target. The directory event names it in the changed properties."""

    targets = [{"id": person, "type": "User", "modifiedProperties": []}]
    if activity == OUTSIDE:
        targets.append({"id": role, "type": "Role", "displayName": "Some role"})
    else:
        targets[0]["modifiedProperties"] = [{"displayName": "Role.TemplateId", "newValue": f'"{role}"'}]
    return {"activityDisplayName": activity, "activityDateTime": ago(days), "result": "success", "targetResources": targets, **extra}


class OutsidePimTests(unittest.TestCase):
    """Julien Ly's lab result: a role assigned directly comes back from PIM with a null startDateTime."""

    def read(self, start=None, log=(), directory_log=(), scopes=("/",), pim=True):
        roles = [
            {"id": f"g-{number}", "principalId": "u-ada", "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": scope}
            for number, scope in enumerate(scopes)
        ]
        self.paths = []

        def listed(_token, path, version="v1.0"):
            self.paths.append(path)
            self.assertNotIn(" ", path)
            if "directoryAudits" in path:
                value = log if "outside" in path else directory_log
                if not isinstance(value, Exception):
                    value = [item for item in value if item["activityDisplayName"] == unquote(path).split("'")[1]]
            elif "/roleDefinitions" in path:
                value = [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]
            elif "/roleAssignments?" in path:
                value = roles
            elif "/roleAssignmentScheduleInstances" in path:
                value = [{**item, "assignmentType": "Assigned", "startDateTime": start} for item in roles]
                value = value if pim else ConnectorError("403")
            else:
                value = []
            if isinstance(value, Exception):
                raise value
            return list(value)

        graph = TrustGraph("tenant")
        graph.add_principal(Principal(id="u-ada", name="Ada", kind=PrincipalKind.HUMAN))
        with mock.patch.object(connectors, "_graph_list", side_effect=listed):
            entra.read_directory_roles(graph, "t")
        self.assertEqual(graph_from_dict(json.loads(json.dumps(graph_to_dict(graph)))), graph)
        return graph, ranked(graph)[0]["standing_privileged_role:g-0"]

    def test_a_role_added_yesterday_scores_the_same_inside_or_outside_pim(self) -> None:
        _, inside = self.read(start=ago(1))
        self.assertFalse([path for path in self.paths if "directoryAudits" in path and "in%20PIM" not in path])
        for logs in ({"log": [added(1)]}, {"directory_log": [added(1, "Add member to role")]}):
            graph, outside = self.read(**logs)
            self.assertEqual(outside.score, inside.score)
            self.assertEqual(graph.grants["g-0"].created_days_ago, 1)
            self.assertIn("It was assigned outside PIM 1 day ago.", outside.summary)
            self.assertIn("Check who assigned it", outside.action)
        self.assertNotIn("outside PIM", inside.summary)

    def test_a_missing_date_does_not_lower_the_score_when_the_log_was_not_read(self) -> None:
        _, new = self.read(start=ago(1))
        failed = ConnectorError("403")
        graph, unread = self.read(log=failed, directory_log=failed)
        self.assertEqual(unread.score, new.score)
        self.assertIn(("start_unread", 14), unread.factors)
        self.assertIn("the map could not tell when, so it is ranked as if it were new", unread.summary)
        self.assertTrue([note for note in map_read_gaps(graph) if note.startswith("The audit log entries")])

    def test_a_role_older_than_the_log_scores_as_old(self) -> None:
        _, old = self.read(start=ago(200))
        graph, unlisted = self.read()
        self.assertEqual(unlisted.score, old.score)
        self.assertIn("The audit log has no entry for it, so it is older than the log or only minutes old.", unlisted.summary)
        self.assertNotIn("Check who", unlisted.action)
        self.assertEqual(map_read_gaps(graph), [])

    def test_only_an_event_for_this_person_and_role_counts(self) -> None:
        for event in (
            added(1, person="u-ben"),
            added(1, role="other"),
            added(1, result="failure"),
        ):
            graph, _ = self.read(log=[event])
            self.assertIsNone(graph.grants["g-0"].created_days_ago)
        graph, _ = self.read(log=[added(20), added(2)])
        self.assertEqual(graph.grants["g-0"].created_days_ago, 2)

    def test_two_scopes_of_one_role_are_not_guessed_apart(self) -> None:
        graph, _ = self.read(log=[added(2)], scopes=("/", "/administrativeUnits/a1"))
        self.assertTrue(all(grant.start_unread and grant.created_days_ago is None for grant in graph.grants.values()))

    def test_a_tenant_without_pim_still_gets_dates(self) -> None:
        graph, packet = self.read(directory_log=[added(3, "Add member to role")], pim=False)
        self.assertEqual(graph.grants["g-0"].created_days_ago, 3)
        self.assertNotIn("outside PIM", packet.summary)

    def test_global_administrator_is_critical_on_a_live_map(self) -> None:
        _, packet = self.read(start=ago(200))
        self.assertIn(("sensitivity:critical", 40), packet.factors)


class AssignerTests(unittest.TestCase):
    """Julien Ly's case: Ben owns Legacy Sync, which can assign any role, and yesterday it gave Ada one."""

    ADA = "standing_privileged_role:g-0"
    BEN = "owner_can_add_credential:u-ben:sp-legacy"
    LEGACY = "permission_to_role:g-perm"

    def read(self, by, start=None, log=(), pim=""):
        role = {"id": "g-0", "principalId": "u-ada", "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"}
        event = added(1, "Add member to role", initiatedBy=by)
        self.asked = []

        def listed(_token, path, version="v1.0"):
            self.assertNotIn("ScheduleRequests", path)
            if "directoryAudits" in path:
                asked = unquote(path).split("'")[1]
                self.asked.append(asked)
                if isinstance(log, Exception):
                    raise log
                return [item for item in (event, *log) if item["activityDisplayName"] == asked]
            if "/roleDefinitions" in path:
                return [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]
            if "/roleAssignments?" in path:
                return [] if pim else [role]
            if "/roleEligibilityScheduleInstances" in path:
                return [{**role, "startDateTime": start, "roleEligibilityScheduleId": "req-1"}] if pim else []
            if "/roleAssignmentScheduleInstances" in path:
                return [] if pim else [{**role, "assignmentType": "Assigned", "startDateTime": start, "roleAssignmentScheduleId": "req-1"}]
            return []

        graph = TrustGraph("tenant")
        for person in ("ada", "ben"):
            graph.add_principal(Principal(id=f"u-{person}", name=person.title(), kind=PrincipalKind.HUMAN))
        graph.add_principal(
            Principal(id="sp-legacy", name="Legacy Sync", kind=PrincipalKind.SERVICE_PRINCIPAL, owner_id="u-ben", app_id="app-legacy")
        )
        graph.add_resource(Resource("graph", "Microsoft Graph", ResourceKind.APP, Sensitivity.MODERATE))
        graph.add_grant(
            Grant("g-perm", "sp-legacy", "graph", "RoleManagement.ReadWrite.Directory", Mechanism.OAUTH_CONSENT, True, 200)
        )
        with mock.patch.object(connectors, "_graph_list", side_effect=listed):
            entra.read_directory_roles(graph, "t")
        self.assertEqual(graph_from_dict(json.loads(json.dumps(graph_to_dict(graph)))), graph)
        return graph, ranked(graph)[0]

    def test_an_application_that_gave_a_role_is_linked_both_ways(self) -> None:
        _, plain = self.read({})
        for app in ({"servicePrincipalId": "sp-legacy"}, {"appId": "APP-LEGACY", "displayName": "Old name"}):
            _, packets = self.read({"app": app})
            ada, ben, legacy = (packets[item] for item in (self.ADA, self.BEN, self.LEGACY))
            self.assertEqual((ada.score, ben.score, legacy.score), tuple(plain[item].score for item in (self.ADA, self.BEN, self.LEGACY)))
            self.assertIn("It was assigned outside PIM by Legacy Sync 1 day ago. Ben has a way to sign in as Legacy Sync.", ada.summary)
            self.assertIn("Check whether Legacy Sync was meant to assign it", ada.action)
            self.assertIn("not who used it", ada.action)
            self.assertEqual(ada.evidence["related_findings"], f"{self.BEN},{self.LEGACY}")
            for packet in (ben, legacy):
                self.assertIn("Legacy Sync already gave Ada Global Administrator. This fix does not take that back.", packet.summary)
                self.assertEqual(packet.evidence["related_findings"], self.ADA)

    def test_each_assigner_reads_differently(self) -> None:
        _, by_ben = self.read({"user": {"id": "u-ben", "displayName": "Ben"}})
        self.assertIn("Ask Ben whether they assigned it", by_ben[self.ADA].action)
        self.assertNotIn("related_findings", by_ben[self.ADA].evidence)
        _, by_self = self.read({"user": {"id": "u-ada"}})
        self.assertIn("by the same account that holds it", by_self[self.ADA].summary)
        self.assertIn("to their own account", by_self[self.ADA].action)
        _, unknown = self.read({})
        self.assertIn("Check who assigned it", unknown[self.ADA].action)

    def test_a_matching_name_is_not_a_match(self) -> None:
        graph, packets = self.read({"app": {"appId": "other", "displayName": "Legacy Sync"}})
        self.assertEqual(graph.grants["g-0"].assigned_by_id, "")
        self.assertIn("by Legacy Sync, which is not on the map, 1 day ago", packets[self.ADA].summary)
        self.assertNotIn("related_findings", packets[self.LEGACY].evidence)

    def test_a_role_given_through_pim_names_who_gave_it(self) -> None:
        """Julien Ly's four real events were two eligible and two active ones."""

        legacy, ben = {"app": {"appId": "app-legacy"}}, {"user": {"id": "u-ben"}}
        for pim, words, finding in (("", "member", self.ADA), ("eligible", "eligible member", "unguarded_activation:g-0")):
            for length in ("permanent", "timebound"):
                activity = f"Add {words} to role in PIM completed ({length})"
                log = [self.event(activity, 2, legacy), self.event(activity, 9, ben, "req-0"), self.event(activity, 1, ben, result="failure")]
                _, packets = self.read({}, start=ago(2), log=log, pim=pim)
                self.assertIn("It was assigned by Legacy Sync 2 days ago.", packets[finding].summary)
                self.assertIn(self.LEGACY, packets[finding].evidence["related_findings"])
                self.assertIn(activity, self.asked)

    def event(self, activity, days, by, request="REQ-1", **extra):
        targets = [{"id": GLOBAL_ADMIN, "type": "Role"}, {"id": "u-ada", "type": "User"}]
        details = [{"key": "RoleAssignmentRequestId", "value": request}]
        return {**added(days, activity, initiatedBy=by), "targetResources": targets, "additionalDetails": details, **extra}

    def test_an_empty_answer_is_not_silent(self) -> None:
        for pim, finding in (("", self.ADA), ("eligible", "unguarded_activation:g-0")):
            graph, packets = self.read({}, start=ago(2), pim=pim)
            self.assertIn("It was assigned 2 days ago. The map could not tell who assigned it.", packets[finding].summary)
            self.assertEqual(packets[finding].evidence["assigner_unread"], "true")
            self.assertFalse([note for note in map_read_gaps(graph) if "audit log" in note])
            graph, packets = self.read({}, start=ago(2), log=ConnectorError("403"), pim=pim)
            self.assertIn("could not tell who", packets[finding].summary)
            self.assertTrue([note for note in map_read_gaps(graph) if "who assigned some Entra roles through PIM" in note])
        _, packets = self.read({})
        self.assertIn("could not tell who", packets[self.ADA].summary)

    def test_an_earlier_assignment_of_the_same_role_is_not_this_one(self) -> None:
        """Julien Ly's replay: Ben gave the role on Monday, it was removed, and today's event has not arrived."""

        ben, legacy = {"user": {"id": "u-ben"}}, {"app": {"appId": "app-legacy"}}
        for pim, words, finding in (("", "member", self.ADA), ("eligible", "eligible member", "unguarded_activation:g-0")):
            activity = f"Add {words} to role in PIM completed (permanent)"
            monday = self.event(activity, 2, ben, "req-0")
            graph, packets = self.read({}, start=ago(0), log=[monday], pim=pim)
            self.assertEqual(graph.grants["g-0"].assigned_by_name, "")
            self.assertIn("It was assigned today. The map could not tell who assigned it.", packets[finding].summary)
            _, packets = self.read({}, start=ago(0), log=[monday, self.event(activity, 0, legacy)], pim=pim)
            self.assertIn("It was assigned by Legacy Sync today.", packets[finding].summary)

    def test_a_role_given_again_outside_pim_does_not_keep_the_old_name(self) -> None:
        ben, legacy = {"user": {"id": "u-ben"}}, {"app": {"appId": "app-legacy"}}
        for activity in ("Remove member from role", "Remove member from role in PIM completed (permanent)"):
            removed = self.event(activity, 0, ben)
            removed["targetResources"] = [
                {"id": "u-ada", "type": "User", "modifiedProperties": [
                    {"displayName": "Role.TemplateId", "oldValue": f'"{GLOBAL_ADMIN}"', "newValue": None}
                ]}
            ]
            graph, packets = self.read(ben, log=[removed])
            grant = graph.grants["g-0"]
            self.assertEqual((grant.start_unread, grant.created_days_ago, grant.assigned_by_name), (True, None, ""))
            self.assertIn("ranked as if it were new", packets[self.ADA].summary)
            again = {**self.event("Add member to role", 0, legacy), "activityDateTime": datetime.now(timezone.utc).isoformat()}
            graph, _ = self.read(ben, log=[removed, again])
            self.assertEqual((graph.grants["g-0"].created_days_ago, graph.grants["g-0"].assigned_by_id), (0, "sp-legacy"))

    def test_a_role_that_starts_later_names_who_asked_and_not_pim(self) -> None:
        """Julien Ly set a role to start five minutes later. PIM signed the completed event."""

        ben = {"user": {"id": "u-ben"}}
        for pim, words, finding in (("", "member", self.ADA), ("eligible", "eligible member", "unguarded_activation:g-0")):
            for signed in ({"user": {"displayName": "Azure AD PIM", "id": None}}, {"app": {"displayName": "Azure AD PIM"}}):
                done = self.event(f"Add {words} to role in PIM completed (timebound)", 0, signed, loggedByService="PIM")
                asked = self.event(f"Add {words} to role in PIM requested (timebound)", 1, ben)
                _, packets = self.read({}, start=ago(0), log=[done, asked], pim=pim)
                self.assertIn("It was assigned by Ben today.", packets[finding].summary)
                _, packets = self.read({}, start=ago(0), log=[done], pim=pim)
                self.assertIn("The map could not tell who assigned it.", packets[finding].summary)
                self.assertNotIn("Azure AD PIM", packets[finding].summary)

    def test_an_application_with_the_name_of_pim_is_not_pim(self) -> None:
        graph, _ = self.read({"app": {"appId": "app-legacy", "displayName": "MS-PIM"}})
        self.assertEqual((graph.grants["g-0"].assigned_by_id, graph.grants["g-0"].created_days_ago), ("sp-legacy", 1))

    def test_a_deleted_application_with_the_name_of_pim_is_not_pim(self) -> None:
        """Julien Ly renamed a deleted application to MS-PIM, and the warning disappeared."""

        for name in ("MS-PIM", "Azure AD PIM"):
            gone = {"app": {"appId": "deleted", "displayName": name}}
            _, packets = self.read(gone)
            self.assertIn(f"by {name}, which is not on the map, 1 day ago", packets[self.ADA].summary)
            self.assertIn("can be a sign of an attack", packets[self.ADA].action)
            log = [
                self.event(f"Add member to role in PIM {step} (permanent)", 0, gone, loggedByService="PIM")
                for step in ("requested", "completed")
            ]
            _, packets = self.read({}, start=ago(0), log=log)
            self.assertIn(f"by {name}, which is not on the map, today", packets[self.ADA].summary)

    def test_the_real_pim_is_matched_by_id(self) -> None:
        graph = self.roles(("r", "/", {"outside_pim": True}))
        graph.add_principal(
            Principal(id="sp-pim", name="MS-PIM", kind=PrincipalKind.SERVICE_PRINCIPAL, app_id="pim", microsoft=True)
        )
        for by, expected in (({"servicePrincipalId": "sp-pim"}, True), ({"appId": "pim"}, True), ({"appId": "x"}, False)):
            event = self.event("Add member to role", 1, {"app": {**by, "displayName": "MS-PIM"}})
            self.assertEqual(entra._by_pim(graph, event), expected)

    def roles(self, *grants):
        graph = TrustGraph("tenant")
        for person in ("u-ada", "u-ben"):
            graph.add_principal(Principal(id=person, name=person, kind=PrincipalKind.HUMAN))
        for number, (role, scope, fields) in enumerate(grants):
            resource = entra.entra_role_resource(role, scope)
            graph.add_resource(Resource(resource, "Role", ResourceKind.DIRECTORY_ROLE, Sensitivity.MODERATE))
            graph.add_grant(
                Grant(f"g-{number}", "u-ada", resource, "Desk", Mechanism.DIRECTORY_ROLE, True, role_definition_id=role, **fields)
            )
        return graph

    def look(self, function, graph, log):
        def listed(_token, path, version="v1.0"):
            return [item for item in log if item["activityDisplayName"] == unquote(path).split("'")[1]]

        with mock.patch.object(connectors, "_graph_list", side_effect=listed):
            function(graph, "t")
        return [(grant.assigned_by_id, grant.created_days_ago, grant.start_unread) for grant in graph.grants.values()]

    def test_the_same_role_on_two_applications_is_told_apart_by_the_request(self) -> None:
        activity = "Add member to role in PIM requested (permanent)"
        log = [self.event(activity, 2, {"user": {"id": "u-ben"}}, "one"), self.event(activity, 2, {"user": {"id": "u-ada"}}, "two")]
        graph = self.roles(
            ("r", "/app-1", {"created_days_ago": 2, "schedule_id": "one"}), ("r", "/app-2", {"created_days_ago": 2, "schedule_id": "two"})
        )
        self.assertEqual(self.look(entra._read_pim_assigners, graph, log), [("u-ben", 2, False), ("u-ada", 2, False)])

    def change(self, activity, days, by, field, value, old=False, scope=""):
        changed = [
            {"displayName": name, "oldValue": item if old else None, "newValue": None if old else item}
            for name, item in ((field, value), ("RoleAssignment.Scope", f'"{scope}"'))
            if item != '""'
        ]
        return {**self.event(activity, days, by), "targetResources": [{"id": "u-ada", "type": "User", "modifiedProperties": changed}]}

    # A real value from Julien Ly's lab tenant. It says Tenant, and the role was for one application.
    CUSTOM = "[AuthorizationScope Type=Tenant, Id={}, IsSelfScope=False]"

    def test_a_custom_role_is_told_apart_by_the_id_and_not_the_type(self) -> None:
        ben, ada, outside = {"user": {"id": "u-ben"}}, {"user": {"id": "u-ada"}}, {"outside_pim": True}

        def custom(days, by, app, activity="Add role assignment to role definition", old=False):
            return self.change(activity, days, by, "RoleDefinition.DisplayName", '"Desk"', old, self.CUSTOM.format(app))

        log = [custom(6, ben, ""), custom(4, ada, "APP-1"), custom(2, ben, "app-2")]
        everywhere = self.roles(("c", "/", outside), ("c", "/app-1", outside), ("c", "/app-2", outside))
        expected = [("u-ben", 6, False), ("u-ada", 4, False), ("u-ben", 2, False)]
        self.assertEqual(self.look(entra._read_role_dates, everywhere, log), expected)
        gone = custom(1, ada, "app-1", "Remove role assignment from role definition", old=True)
        left = self.roles(("c", "/", outside), ("c", "/app-2", outside))
        self.assertEqual(self.look(entra._read_role_dates, left, [*log, gone]), [expected[0], expected[2]])
        only = self.roles(("c", "/app-2", outside))
        self.assertEqual(self.look(entra._read_role_dates, only, [custom(1, ada, "")]), [("", None, False)])

    def test_a_role_on_an_administrative_unit_is_told_apart_by_the_target(self) -> None:
        """Julien Ly's real events have no RoleAssignment.Scope here. The unit is a target of its own."""

        ben, ada, outside = {"user": {"id": "u-ben"}}, {"user": {"id": "u-ada"}}, {"outside_pim": True}

        def unit(activity, days, by, unit_id, old=False):
            event = self.change(activity, days, by, "Role.TemplateId", '"r"', old)
            event["targetResources"].append({"id": unit_id, "type": "AdministrativeUnit", "modifiedProperties": []})
            return event

        restricted = "scoped over Restricted Management Administrative Unit"
        log = [unit("Add scoped member to role", 5, ben, "AU-1"), unit(f"Add member to role {restricted}", 2, ada, "au-2")]
        both = self.roles(("r", "/administrativeUnits/au-1", outside), ("r", "/administrativeUnits/au-2", outside))
        self.assertEqual(self.look(entra._read_role_dates, both, log), [("u-ben", 5, False), ("u-ada", 2, False)])
        gone = unit(f"Remove member from role {restricted}", 1, ada, "au-2", old=True)
        left = self.roles(("r", "/administrativeUnits/au-1", outside))
        self.assertEqual(self.look(entra._read_role_dates, left, [*log, gone]), [("u-ben", 5, False)])

    def test_the_same_role_on_two_applications_outside_pim_is_told_apart_by_scope(self) -> None:
        """Julien Ly found the application in RoleAssignment.Scope, with a different prefix on a removal."""

        ben, ada = {"user": {"id": "u-ben"}}, {"user": {"id": "u-ada"}}
        outside = {"outside_pim": True}

        def given(activity, days, by, app, **extra):
            return self.change(activity, days, by, "Role.TemplateId", '"r"', scope=app, **extra)

        one = given("Add scoped member to role", 5, ben, "Application_APP-1")
        two = given("Add scoped member to role", 2, ada, "Application_app-2")
        vague = given("Add member to role outside of PIM (permanent)", 2, ada, "")
        both = self.roles(("r", "/app-1", outside), ("r", "/app-2", outside))
        self.assertEqual(self.look(entra._read_role_dates, both, [one, two, vague]), [("u-ben", 5, False), ("u-ada", 2, False)])
        gone = given("Remove scoped member from role", 1, ada, "DirectoryObject_app-2", old=True)
        left = self.roles(("r", "/app-1", outside))
        self.assertEqual(self.look(entra._read_role_dates, left, [one, two, vague, gone]), [("u-ben", 5, False)])
        again = self.roles(("r", "/app-1", outside), ("r", "/app-2", outside))
        self.assertEqual(self.look(entra._read_role_dates, again, [one, two, vague, gone]), [("u-ben", 5, False), ("", None, True)])
        custom = [
            self.change("Add role assignment to role definition", days, by, "RoleDefinition.DisplayName", '"Desk"', scope=scope)
            for days, by, scope in ((6, ben, ""), (1, ada, self.CUSTOM.format("app-1")))
        ]
        self.assertEqual(self.look(entra._read_role_dates, self.roles(("c", "/", outside)), custom), [("u-ben", 6, False)])

    def test_scoped_and_custom_roles_outside_pim_are_found(self) -> None:
        ben, ada = {"user": {"id": "u-ben"}}, {"user": {"id": "u-ada"}}
        outside = {"outside_pim": True}

        change = self.change
        custom = change("Add role assignment to role definition", 3, ben, "RoleDefinition.DisplayName", '"Desk"')
        self.assertEqual(self.look(entra._read_role_dates, self.roles(("c", "/", outside)), [custom]), [("u-ben", 3, False)])
        gone = change("Remove role assignment from role definition", 1, ben, "RoleDefinition.DisplayName", '"Desk"', old=True)
        self.assertEqual(self.look(entra._read_role_dates, self.roles(("c", "/", outside)), [custom, gone]), [("", None, True)])
        scoped = change("Add scoped member to role", 4, ben, "Role.TemplateId", '"r"')
        wide = change("Add member to role", 6, ada, "Role.TemplateId", '"r"')
        self.assertEqual(self.look(entra._read_role_dates, self.roles(("r", "/app-1", outside)), [scoped, wide]), [("u-ben", 4, False)])
        both = self.roles(("r", "/app-1", outside), ("r", "/", outside))
        self.assertEqual(self.look(entra._read_role_dates, both, [scoped, wide]), [("u-ben", 4, False), ("u-ada", 6, False)])
        twins = self.roles(("r", "/app-1", outside), ("r", "/app-2", outside))
        self.assertEqual(self.look(entra._read_role_dates, twins, [scoped]), [("", None, True)] * 2)

    def test_a_role_older_than_the_log_is_not_looked_up(self) -> None:
        _, packets = self.read({}, start=ago(200))
        self.assertEqual(self.asked, [])
        self.assertNotIn("could not tell who", packets[self.ADA].summary)


if __name__ == "__main__":
    unittest.main()
