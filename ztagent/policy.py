"""Charter thresholds for the read-only assessor.

Auto is for expired exceptions and cold paths. A path is cold when it is at
least COLD_DAYS old and its last recorded use is COLD_DAYS ago or more. When the
map did not read the age or the last use, the path is not cold. A grant created this
week is drift, even when nobody has used it yet, and it stays on approve.
"""

from __future__ import annotations

COLD_DAYS = 90
OWNER_GRACE_DAYS = 14
SECRET_MAX_DAYS = 90
DRIFT_DAYS = 7
LIVE_USE_DAYS = 7

# What a permission or an Entra role can change, beyond the data it reads.
# Groups. members: who is in a security or Microsoft 365 group. rules: the rule of a dynamic one.
# role_groups: a group that can hold an Entra role. pim_members: any group in PIM for Groups.
# packages: whatever an entitlement management catalog holds.
_MEMBERS = frozenset({"security_members", "m365_members"})
_RULES = frozenset({"security_rules", "m365_rules"})
GROUP_POWERS = _MEMBERS | _RULES | {"role_groups", "pim_members", "packages"}
# Applications. credentials: the secrets or owners of an app registration in this tenant.
# instance_credentials: the same on a service principal, which an app instance lock protects.
# agent_credentials: an agent identity blueprint. app_roles: application permissions on any API except Microsoft Graph.
CREDENTIAL_POWERS = frozenset({"credentials", "instance_credentials", "agent_credentials"})
_APPLICATIONS = frozenset({"credentials", "instance_credentials", "app_roles"})
# People. passwords: users who hold no role that protects them. all_passwords: any user.
# methods: MFA methods too, so MFA does not stop it. federation: who a domain trusts to sign its users in.
USER_POWERS = frozenset({"passwords", "all_passwords", "methods", "federation"})
_METHODS = frozenset({"all_passwords", "methods"})
# What guards an activation: PIM settings for Entra roles or for groups, and Conditional Access policies.
SETTING_POWERS = frozenset({"role_settings", "group_settings", "access_policies"})
PERMISSION_POWERS = {
    "GroupMember.ReadWrite.All": _MEMBERS,
    "Group.ReadWrite.All": _MEMBERS | _RULES,
    "Directory.ReadWrite.All": _MEMBERS | _RULES | {"credentials", "instance_credentials"},
    "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup": frozenset({"pim_members"}),
    "PrivilegedAccess.ReadWrite.AzureADGroup": frozenset({"pim_members"}),
    "EntitlementManagement.ReadWrite.All": frozenset({"packages"}),
    "Application.ReadWrite.All": _APPLICATIONS,
    "AgentIdentityBlueprint.AddRemoveCreds.All": frozenset({"agent_credentials"}),
    "AgentIdentityBlueprint.ReadWrite.All": frozenset({"agent_credentials"}),
    "User-PasswordProfile.ReadWrite.All": frozenset({"all_passwords"}),
    "UserAuthenticationMethod.ReadWrite.All": _METHODS,
    "UserAuthMethod-TAP.ReadWrite.All": _METHODS,
    "UserAuthMethod-Passkey.ReadWrite.All": _METHODS,
    "Domain.ReadWrite.All": frozenset({"federation"}),
    "Domain-InternalFederation.ReadWrite.All": frozenset({"federation"}),
    "RoleManagementPolicy.ReadWrite.Directory": frozenset({"role_settings"}),
    "RoleManagementPolicy.ReadWrite.AzureADGroup": frozenset({"group_settings"}),
    "Policy.ReadWrite.ConditionalAccess": frozenset({"access_policies"}),
}
# Used when the map has a built-in role's name and did not read what the role allows.
ROLE_POWERS = {
    "Groups Administrator": _MEMBERS | _RULES,
    "User Administrator": _MEMBERS | _RULES | {"packages", "passwords", "app_roles"},
    "Directory Writers": _MEMBERS | _RULES | {"app_roles"},
    "Identity Governance Administrator": _MEMBERS | {"packages", "app_roles"},
    "Partner Tier1 Support": _MEMBERS | {"credentials", "passwords", "app_roles"},
    "Partner Tier2 Support": _MEMBERS | {"credentials", "all_passwords", "federation", "app_roles"},
    "Intune Administrator": frozenset({"security_members", "security_rules"}),
    "Windows 365 Administrator": frozenset({"security_members", "security_rules"}),
    "Knowledge Administrator": frozenset({"security_members"}),
    "Knowledge Manager": frozenset({"security_members"}),
    "Exchange Administrator": frozenset({"m365_members"}),
    "SharePoint Administrator": frozenset({"m365_members"}),
    "SharePoint Advanced Management Administrator": frozenset({"m365_members"}),
    "Teams Administrator": frozenset({"m365_members"}),
    "Yammer Administrator": frozenset({"m365_members"}),
    "Application Administrator": _APPLICATIONS,
    "Cloud Application Administrator": _APPLICATIONS,
    "Hybrid Identity Administrator": _APPLICATIONS | {"federation"},
    "Agent ID Administrator": frozenset({"agent_credentials"}),
    "AI Administrator": frozenset({"agent_credentials"}),
    "Password Administrator": frozenset({"passwords"}),
    "Helpdesk Administrator": frozenset({"passwords"}),
    "Authentication Administrator": frozenset({"passwords", "methods"}),
    "Privileged Authentication Administrator": _METHODS,
    "Security Administrator": frozenset({"passwords", "federation", "access_policies"}),
    "Security Operator": frozenset({"passwords"}),
    "Entra SOC Identity Responder": frozenset({"passwords"}),
    "Conditional Access Administrator": frozenset({"access_policies"}),
    "Domain Name Administrator": frozenset({"federation"}),
    "External Identity Provider Administrator": frozenset({"federation"}),
}
# These assign any role, so they are ranked for that and not for each thing they could change.
ASSIGNS_ANY_ROLE = frozenset({"Global Administrator", "Privileged Role Administrator"})
# These can reset the password of any user, including a Global Administrator.
RESETS_ANYONE = frozenset({"Privileged Authentication Administrator", "Partner Tier2 Support"})
# Holding one of these leads to every role.
TIER_ZERO = ASSIGNS_ANY_ROLE | RESETS_ANYONE

# Microsoft's "Who can reset passwords" table: the roles a person can hold and still be reset by each role.
# A role that is not listed here can reset only people who hold no role.
_ANY_RESETTER = frozenset({"Directory Readers", "Guest Inviter", "Password Administrator"})
_READERS = frozenset(
    {"Message Center Reader", "Reports Reader", "User Experience Success Manager", "Usage Summary Reports Reader"}
)
RESETS = {
    "Password Administrator": _ANY_RESETTER,
    "Helpdesk Administrator": _ANY_RESETTER | _READERS | {"Helpdesk Administrator"},
    "Authentication Administrator": _ANY_RESETTER | _READERS | {"Authentication Administrator"},
    "User Administrator": _ANY_RESETTER
    | _READERS
    | {"Groups Administrator", "Helpdesk Administrator", "User Administrator"},
}

# Application permissions on APIs other than Microsoft Graph that open every mailbox or site.
DATA_APP_ROLES = frozenset(
    {
        "full_access_as_app",
        "Mail.Read",
        "Mail.ReadWrite",
        "Mail.Send",
        "Sites.Read.All",
        "Sites.ReadWrite.All",
        "Sites.Manage.All",
        "Sites.FullControl.All",
        "Files.Read.All",
        "Files.ReadWrite.All",
    }
)

_CHANGES = {"credentials/update", "owners/update", "allproperties/update"}
_USER_ACTIONS = {
    "password/update": {"passwords"},
    "authenticationmethods/create": {"passwords", "methods"},
    "authenticationmethods/basic/update": {"passwords", "methods"},
}
_FEDERATION_ACTIONS = {
    "federation/update",
    "federationconfiguration/create",
    "federationconfiguration/basic/update",
    "allproperties/alltasks",
}


def action_powers(actions: list[str]) -> frozenset[str]:
    """What a role can change, from the resource actions in its definition.

    An owner can add a credential to an application or a member to a group, so
    changing the owners counts as changing those. `allTasks` on users, groups, or
    applications is left out. Only Global Administrator has it, and that role is
    already ranked for everything.
    """

    found: set[str] = set()
    for action in actions:
        namespace, _, path = action.lower().partition("/")
        if namespace != "microsoft.directory":
            continue
        name, _, change = path.partition("/")
        entity, _, subtype = name.partition(".")
        if entity == "entitlementmanagement" and change in {"allproperties/alltasks", "allproperties/update"}:
            found.add("packages")
        elif entity == "groupsassignabletoroles" and change in {"members/update", *_CHANGES}:
            found.add("role_groups")
        elif entity == "applications" and change in _CHANGES:
            found.add("credentials")
        elif entity == "serviceprincipals" and change in _CHANGES:
            found.add("instance_credentials")
        elif entity == "serviceprincipals" and change == "approleassignedto/update":
            found.add("app_roles")
        elif entity == "agentidentityblueprints" and change in _CHANGES:
            found.add("agent_credentials")
        elif entity == "users":
            found |= _USER_ACTIONS.get(change, set())
        elif entity == "domains" and change in _FEDERATION_ACTIONS:
            found.add("federation")
        elif entity == "conditionalaccesspolicies" and change == "basic/update":
            found.add("access_policies")
        elif entity == "groups":
            kinds = {"security": ("security",), "unified": ("m365",)}.get(subtype.split(".")[0], ("security", "m365"))
            if change in {"members/update", "owners/update", "allproperties/update"}:
                found.update(f"{kind}_members" for kind in kinds)
            if change in {"dynamicmembershiprule/update", "allproperties/update"}:
                found.update(f"{kind}_rules" for kind in kinds)
    return frozenset(found)


# Makes a user eligible, so the user still activates the role.
ELIGIBILITY_WRITER = "RoleEligibilitySchedule.ReadWrite.Directory"
# Application permissions that let an application hand out any Entra role.
ROLE_WRITERS = {
    ELIGIBILITY_WRITER: "make any user it picks eligible for any Entra role, including Global Administrator",
    "RoleManagement.ReadWrite.Directory": "assign any Entra role, including Global Administrator",
    "RoleAssignmentSchedule.ReadWrite.Directory": "assign any Entra role, including Global Administrator, through PIM",
    "AppRoleAssignment.ReadWrite.All": (
        "grant itself any application permission, including RoleManagement.ReadWrite.Directory, "
        "and then assign any Entra role"
    ),
    "PrivilegedAssignmentSchedule.ReadWrite.EntraAppRole": (
        "grant itself any application permission through PIM, including RoleManagement.ReadWrite.Directory, "
        "and then assign any Entra role"
    ),
}

# Read-all mail and files are broad because an agent can copy them out.
# Selected scopes are not in this set and do not match the ".All" suffix.
BROAD_PERMISSIONS = frozenset(
    {
        "Files.ReadWrite.All",
        "Files.Read.All",
        "Mail.ReadWrite",
        "Mail.Read",
        "Mail.Send",
        "Directory.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory",
        "RoleAssignmentSchedule.ReadWrite.Directory",
        "RoleEligibilitySchedule.ReadWrite.Directory",
        "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
        "PrivilegedAccess.ReadWrite.AzureADGroup",
        "Application.ReadWrite.All",
        "Sites.ReadWrite.All",
        "Sites.FullControl.All",
        "Chat.ReadWrite.All",
        "User.ReadWrite.All",
        "Group.ReadWrite.All",
        "Policy.ReadWrite.ConditionalAccess",
    }
)

PRIVILEGED_ROLES = frozenset(
    {
        "Global Administrator",
        "Privileged Role Administrator",
        "Privileged Authentication Administrator",
        "Exchange Administrator",
        "SharePoint Administrator",
        "Application Administrator",
        "Cloud Application Administrator",
        "User Administrator",
        "Partner Tier2 Support",
    }
)


def is_broad(permission: str) -> bool:
    return permission in BROAD_PERMISSIONS or permission.endswith(".All")


def is_privileged(permission: str) -> bool:
    return permission in PRIVILEGED_ROLES


def is_cold(
    last_used_days: int | None,
    created_days_ago: int | None,
    *,
    cold_days: int = COLD_DAYS,
) -> bool:
    """True when the path is old, and a recorded last use shows that nobody uses it.

    No record of use can mean that the map never read it, so it does not count as disuse.
    """

    if created_days_ago is None or last_used_days is None:
        return False
    return created_days_ago >= cold_days and last_used_days >= cold_days
