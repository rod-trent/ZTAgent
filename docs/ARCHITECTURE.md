# ZTAgent

Zero Trust programs stall because they are run as inventories, rollouts, and exception reviews. Access changes every day. An automated attacker uses whatever path is open now: a standing admin role, an OAuth grant, a shared agent credential, an unmanaged copilot.

ZTAgent is five agents on one trust graph. They rank the paths automation would use first, and each gap becomes a task a person authorizes. The audit log is the backlog a person reads and the source each agent reads before it suggests the next task.

Time-to-trust is the measure that matters: how long a new or changed path stays open before it is verified, tightened, or removed. High blast-radius paths should be measured in minutes.

## The agents

Five agents share one trust graph, one charter, and one audit log. Each agent has one job. It suggests its own tasks. A person authorizes each task before that agent performs it.

The audit log is the source they share. A person reads it as a narrative. An agent reads the same events to see activity since the last event it processed, to suggest the next task, and to cite an earlier decision. A suggestion names the event ids it used. A later agent does not invent a task that the log does not support.

| Agent | Task | Suggests a task when the log shows |
| --- | --- | --- |
| Cartographer | Map principals, resources, and grants | No map has been requested, or the ranking is in the log and a later read has not been denied |
| Assessor | Rank every path and name the owner of each gap | The cartographer's map was authorized and accepted |
| Registrar | Give AI agents their own identity, scoped tools, and a sponsor | The assessor recorded a gap that belongs to an AI principal |
| Enforcer | Change consents, standing privilege, credentials, exceptions, and attestation | The assessor recorded an access gap |
| Evidence | Record the human decision for other agents to read | A task was authorized or denied |

Authorizing a task records the decision. The cartographer then reads the directory and writes the map into the log. Authorizing a gap lets the owning agent apply that change and record `applied: true`. The result is the source for the next agent. The registrar and the enforcer read the assessor's accepted ranking. They do not run a second scoring pass of their own.

A person authorizes one request by default. `--full` is the option to authorize that agent's whole task: every current request, and every later request that agent suggests. A full grant for the enforcer does not cover the registrar. A second full grant for the same agent is rejected and the rejection is logged. A full grant applies a fix that opens no new finding. A fix that still opens a finding is held until the other fixes for that agent are done, then checked again. If it still opens a finding, it waits for a person.

The recommendation on a gap is still `auto`, `approve`, or `watch`. That is the agent's advice. `auto` means the path is expired or cold and the agent recommends authorizing the change. It does not skip the person.

## Charter

Thresholds are constants in `ztagent/policy.py`.

A path is **cold** when it is at least 90 days old and its last recorded use is at least 90 days ago. If the map did not read the age or the last use, the path is not cold. A grant created this week is drift, even with no use yet, and it stays on approve. A secret older than 90 days is rotated when the principal is still in use, and disabled when the principal is cold. An ownerless non-human principal has 14 days to gain an owner before a sensitive path becomes an approve packet. If its age was not read, it does not get those 14 days. Microsoft answers for the applications it publishes, so they need no owner in the tenant. An AI agent is accountable when it has a sponsor. A sponsor answers for the agent and cannot add its credentials. An owner can.

| Recommendation | What the agent tells the person |
| --- | --- |
| Auto | Expired exception. Cold standing privileged role. Cold broad consent on high or critical data. Cold secret past 90 days. The agent recommends authorizing the change. |
| Approve | Live versions of those gaps. Agent using a person's delegated grants. Broad agent tool opened within 7 days. Sensitive access without attestation. Ownerless non-human past 14 days that can reach sensitive or broad access. |
| Watch | Ownerless non-human still inside 14 days, or an older ownerless principal with no sensitive path. |

An age or a last use that was not read is `None`, not zero. A path with no age is not drift, and a path with no last use is not unused. On a tenant, the map reads these dates:

| Date | Where it comes from |
| --- | --- |
| When an application was added | `createdDateTime` on the service principal. Microsoft does not document it there, so it is a separate read. If it is refused or empty, the app registration's `createdDateTime` is used |
| When a permission was granted | `createdDateTime` on the app role assignment |
| When an Entra role was assigned | `startDateTime` on the PIM schedule instance, because the role assignment has no date. For a role assigned outside PIM, the audit log |
| When an Azure role was assigned | `createdOn` on the role assignment |
| How old a client secret is | The oldest `startDateTime` in `passwordCredentials` on the app registration, leaving out expired secrets |

PIM returns a null `startDateTime` for a role assigned outside PIM. Julien Ly found this on a lab tenant, and found the date in the audit log. When a standing role has no date, `_read_role_dates` in `entra.py` looks for "Add member to role outside of PIM (permanent)" and "Add member to role" for that person and role, and takes the latest one after the last removal. A role scoped to one application or unit is logged as "Add scoped member to role", and a custom role as "Add role assignment to role definition", with its name in `RoleDefinition.DisplayName`. Julien Ly found both. The matching removal activities are read too. `RoleAssignment.Scope` in the event names the application, as `Application_<object ID>` when the role is given and `DirectoryObject_<object ID>` when it is removed, and that ID is the end of `directoryScopeId`. A custom role has `[AuthorizationScope Type=Tenant, Id=<object ID>, IsSelfScope=False]` there. The type says `Tenant` even for one application, so the map uses only the ID, which is empty for the whole tenant. A built-in role on an administrative unit has no `RoleAssignment.Scope`, and the unit is an entry of its own in `targetResources`. Julien Ly found all three in real events, so the same role at two scopes is told apart. That read needs `AuditLog.Read.All`. Microsoft keeps the log for 7 days on a free tenant and 30 on a paid one.

| What the audit log says | Score | The finding |
| --- | --- | --- |
| When the role was assigned | By its age, like any other role | Says how long ago it was assigned outside PIM. Within 7 days it also asks who assigned it |
| Nothing | As an older role, because the log keeps at least 7 days | Says it is older than the log or only minutes old, because Julien Ly saw events take almost seven minutes to arrive |
| The role was removed, and nothing since | As if it were new | Says the map could not tell when |
| It was not read, or the person holds the role at two scopes and the event does not say which | As if it were new (`start_unread`, 14 points) | Says the map could not tell when |

Julien Ly replayed a real event from his lab tenant, and either activity was enough to find the date.

The same event says who assigned the role, in `initiatedBy`. For a role assigned through PIM in the last 30 days, `_read_pim_assigners` looks for "Add member to role in PIM" or "Add eligible member to role in PIM", requested and completed, each in a permanent and a timebound version. The requested event is asked first, because PIM signs the completed one itself when a role starts later. The map never names PIM as the assigner. It recognizes `MS-PIM` by its ID on the map, and "Azure AD PIM" only on a completed event that PIM logged, because a deleted application can keep PIM's name in the log. PIM's own request lists hold the same name, but reading them needs a write permission such as `RoleEligibilitySchedule.ReadWrite.Directory`. Without it, Graph answers `200 OK` with an empty list. Julien Ly found that with his lab app, and his four real audit events all matched, so the map uses the log and never asks for the write permission. The event's `RoleAssignmentRequestId` has to equal the `roleAssignmentScheduleId` or `roleEligibilityScheduleId` of the assignment. Julien Ly found that they matched on all twelve assignments he checked. PIM shows a new assignment minutes before its event arrives, so without that check the map could name whoever gave the same role earlier. When a recent role has no match, the finding says the map could not tell who assigned it. The map matches them by object ID or `appId`, never by display name, because anyone can choose a name. A finding about a role names who gave it and lists the findings about them in `related_findings`: what they hold, and who can sign in as them. Those findings point back, and say that removing the path does not take the role back. The score does not change. When an application gave the role, the log names the application and not the person who used it, and the finding says so.

A live read lists every Entra role as moderate. The findings about a standing role, an unguarded activation, or a way into a group score the role by what its holder can do with it, so Global Administrator is critical there.

The map does not read when an application, a permission, or a role was last used. So on a tenant nothing is recommended for removal as unused, and the finding says the map has no record of the last use. Julien Ly found both halves of this by replaying responses from his tenant: ages that were never read, and a role that would have been called unused once they were.

An application is Microsoft's when `appOwnerOrganizationId` is one of the two tenants Microsoft registers its own applications in. An owner is proposed only when that person already owns or sponsors something on the map. Otherwise the task names nobody, and write-back assigns nobody.

The connector sets `AccessException.expired`. The engine does not parse the expiry date, so the clock and the timezone stay with the system that recorded the exception.

Broad means a permission in the mail, file, site, and directory set in `policy.py`, or any permission ending in `.All`. `Mail.Read` is broad because an agent can copy the mailbox. `Files.Read.Selected` is not. Privileged directory roles are a separate list. Just-in-time assignment of those roles produces no standing-role packet when activation needs approval or MFA. Ada Lopez and Chris Berg in the demo hold the same Global Administrator role. Only the standing assignment produces a packet.

Ownership is an edge in both directions. The cartographer records every owner or sponsor of each non-human. The assessor also ranks what a person can reach through an app they own: an owner of a service principal can add a credential and sign in as that app, without activating a directory role. Each owner is a separate path. A sponsor edge does not create that path. A managed identity service principal cannot be modified directly, and Azure manages its credentials. An owner cannot add a secret to it. When the map records the Azure resource that runs the identity, the assessor ranks a person whose standing assignment can change or run that resource. Contributor can, including Contributor inherited from the subscription or the resource group. Reader cannot. A permission that only reads, including a read action, cannot. If a managed identity holds access and the map did not read the Azure resource, the assessor opens a finding, those grants stay off the clear list, and a standing grant that can run an Azure resource stays off the clear list too. If the resource is known and Azure RBAC was not read, the assessor opens a finding that says so. A system-assigned identity can name its Azure resource in the service principal `alternativeNames`. A user-assigned identity can sit on several resources. When Azure is read, the map lists those resources and ranks a person who can assign the identity and run code on another resource. A role assignment whose `principalType` is Group stays on the map even when the group is not yet a mapped principal. The assessor then opens a finding that the assignment exists and membership was not checked, and the managed identity's grant stays off the clear list. An assignment that `atScope()` returns for a resource applies to that resource, so the grant records it in `applies_to` even when the map has not linked the scope chain. The map links each subscription to its management groups from `managementGroupAncestorsChain` in Resource Graph, and lists the subscriptions under each management group that holds an assignment. If the chain or those subscriptions were not read, the map says so. When a fix changes an assignment above the resource on the path, the preview names the scope and the other subscriptions or resource groups under it, and `side_effects.wider_scope` carries that text. A full-task grant does not apply that fix. It waits for a person.

The Azure read stores each role definition's `actions`, `notActions`, `dataActions`, and `notDataActions` on the grant. `azure_access` in `rules.py` matches them against the host's ARM type, with Azure wildcards. A role that can write the host, run a command on it, or add an extension can run code there. A role with a virtual machine login data action can sign in, and code on the machine can request a token for its managed identity. A role that can write role assignments can give its holder a role that runs the host. If the assignment has a condition, the packet says the map did not evaluate it. Without a role definition, as in the Contoso fixture, the role name decides. ARM lists follow `nextLink`, and Resource Graph queries follow `$skipToken`, so every page is read.

For each host, the read also lists deny assignments, PIM eligibility, and PIM activations with `atScope()`. A deny assignment is kept on the host when it applies there. A deny that skips child scopes applies only at its own scope. It blocks an action for its principals and for members of its groups, unless the person is excluded. `access_for` in `rules.py` checks each action that opens the path against those denies, so a deny on one action leaves a path open through another. A PIM-eligible assignment is a grant with `standing` false and `pim` set to `eligible`. An activated assignment is marked `activated` with its end time. If one of these reads fails, the host records it in `unread`, the map says so, and the grants of an identity that runs there stay off the clear list. A failed PIM eligibility read can hide a person, so it also produces `managed_identity_rbac_unread`.

PIM settings decide whether such a grant is just-in-time. `read_activation_policies` in `azure.py` reads `roleManagementPolicyAssignments` at the grant's scope, matches the role definition, and parses the effective rules. It reads approval from `Approval_EndUser_Assignment`, MFA, justification, and ticket from `Enablement_EndUser_Assignment`, an authentication context from `AuthenticationContext_EndUser_Assignment`, and the longest activation from `Expiration_EndUser_Assignment`. If the assignment lists only a `policyId`, the policy is read for its rules. `live_grant` in `rules.py` treats a PIM grant as clear only when the settings were read and activation needs approval, MFA, or an authentication context that Conditional Access enforces for that person. Justification or a ticket alone does not count. An eligible or activated grant without one of those controls is ranked like standing access, and the packet says what activation needs. If the settings were not read, the packet says that, and the grant stays off the clear list. The fix for a PIM grant is to require approval or MFA. PIM settings belong to the role at a scope, so the preview applies the change to every PIM grant of that role there and names the other holders. A full-task grant holds that fix for a person. Write-back does not change PIM settings. It records the decision and says the live settings were not changed. The same rule covers privileged Entra roles: an eligible Global Administrator whose activation needs no approval or MFA is ranked as `unguarded_activation`.

An authentication context is a label, and the grant keeps it in `activation_context`. `read_conditional_access` in `entra.py` reads the policies that target the labels in use, and the groups each affected person belongs to. `context_check` in `conditional.py` then answers for one person:

| Result | When | Ranked |
| --- | --- | --- |
| `enforced` | An enabled policy applies to the person and asks for MFA, an authentication strength that satisfies MFA, a compliant or hybrid joined device, or a block | No |
| `fallback` | No policy targets the context, so PIM requires MFA | No |
| `avoidable` | Every policy that applies stops applying after a change the person can make without approval or MFA: joining a group it excludes, activating a role it excludes, or leaving the only group it includes | Yes |
| `not_enforced` | Every policy that targets it is off, in report-only mode, leaves the person out, or asks only for something weaker, such as terms of use | Yes |
| `unevaluated` | A policy depends on a condition, control, or membership the map cannot evaluate, such as sign-in risk or a trusted location | Yes |
| `unread` | The policies were not read | Yes |

A policy in report-only mode still targets the context, so PIM does not fall back to MFA and asks for nothing more. Julien Ly confirmed this on a lab tenant. `read_conditional_access` also reads who can change the groups an enabled policy names, and the map says so when it could not. It judges what a person can change about their own place in the policy, not what someone else could change for them.

With `OR`, a policy counts as its weakest option. A policy scoped to a directory role does not apply through the role being activated, because the person does not hold it yet. When a group is eligible, each member is checked. Julien Ly tested three contexts on a lab tenant: one policy off, one for somebody else, and one scoped to the role being activated. The map said none of them covered the account, and it activated all three roles with a password and no MFA. Approval or MFA set in PIM keeps the grant clear whatever the context says. PIM can accept MFA from earlier in the session, and the clear list says so unless approval is required or the policy asks for a new sign-in every time.

`read_directory_roles` in `entra.py` reads Entra role assignments, PIM eligibility, PIM activations, and the PIM settings for each role from Graph. A role that is both assigned and activated stays standing. A role scoped to an administrative unit is a separate resource. PIM settings for an Entra role cover the role everywhere, so the preview names every other holder. A tenant read that fails is listed in `TrustGraph.unread`, and the map says so.

A group that holds Azure access has its members read from Graph with `transitiveMembers`, so members of nested groups count. A user who is not on the map yet is added as a person. Each member is ranked through the group, and the packet names the group. Removing the group's assignment ends it for every member, so the preview names the other members, and a full-task grant leaves that fix for a person. If membership cannot be read, the group finding stays.

People can also get into a group. `read_groups` in `entra.py` reads the owners of each group that holds access, its PIM for Groups eligibility and activations, and its two PIM policies, one for membership and one for ownership. Each way in is a grant on the group itself, a resource of kind `group`, with the permission `Group member` or `Group owner`. An owner counts because an owner can add members. A nested group, or a group that is eligible to join, is read the same way until no new group appears. Someone who is in a group only through an activation is recorded as an activated step, not as an active member. A dynamic group, or one synced from on-premises, has no such steps.

`routes` in `groups.py` lists each person who can use a grant and the steps they take. `live_route` in `rules.py` ranks a route only when no step and no role on it asks that person for approval, MFA, or an enforced context. An Azure role reached this way is ranked as `managed_identity_use` or `managed_identity_attach`, and a privileged Entra role as `group_path_to_role`. The packet names every step. The fix is the PIM setting on the role when the role is in PIM, then the PIM setting on the group, then removing the owner. If the same person has a second way to the same access, the preview says the finding stays. A group with a standing privileged role and no active members is judged by its ways in, not as a standing role.

If the owners or the eligible members were not read, the group keeps that in `access_unread`. Its grants stay off the clear list, and the assessor opens `managed_identity_group_unread` or `role_group_unread`. Approval or MFA on the role settles it, because that holds for everyone. A failed read of activations only leaves a person listed as an active member, so the map notes it. When the fix is on the group, write-back changes nothing live. In particular it does not remove the group's Azure assignment.

Applications count as well. Graph v1.0 leaves service principals out of a group's member and owner lists without saying so, so `_read_applications` in `entra.py` reads them from the beta lists, which is Microsoft's documented workaround. If that read fails, the group records the application members or owners as unread. A service principal cannot be eligible in PIM, so an eligible role or an eligible group gives an application in it nothing, and only a standing membership or ownership counts. An application in a group that holds a privileged role is ranked as `group_path_to_role` even when it is an active member, because the advice for the group is just-in-time access and an application cannot use that. `held_grants` in `rules.py` adds what an application's groups hold to what it holds itself. The owner, unowned, stale credential, and managed identity rules all use it, so a person who can sign in as the application, or run code as the identity, is ranked for the group's access. A path through a managed identity is ranked for the strongest access the person does not already hold, and skipped when there is none.

A permission or an Entra role can open a group too. `opens` in `groups.py` says what each one can change, from `PERMISSION_POWERS` and `ROLE_POWERS` in `policy.py`. `GroupMember.ReadWrite.All`, `Group.ReadWrite.All`, and `Directory.ReadWrite.All` change the members of a group the application does not own. `ways_into` adds the grant as a step on the way in, and the step keeps the grant's id, so the fix changes that grant: an application loses it, and a person's role becomes just-in-time. A delegated permission is not a step. `read_group_members` records what limits a group in `locks`:

| Lock | Graph property | What it stops |
| --- | --- | --- |
| `synced` | `onPremisesSyncEnabled` | Every permission here |
| `restricted` | `isManagementRestricted` | Every permission here |
| `role_assignable` | `isAssignableToRole`, or the group holds an Entra role | The three permissions above |
| `dynamic` | `groupTypes` | `GroupMember.ReadWrite.All` and the PIM permissions. The other two can edit the membership rule |

`PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup` and `PrivilegedAccess.ReadWrite.AzureADGroup` add members through PIM for Groups. Microsoft's reference lists no exception for a role-assignable group when an application uses them, so the assessor counts those groups as open to them. The application can add any user it picks, so an eligible step or role after the permission counts, and a Conditional Access policy guards it only when the policy covers every user.

Roles such as Groups Administrator, User Administrator, and Intune Administrator change members too. On a tenant, `role_powers` in `entra.py` reads the actions in each role definition, so a custom role counts for what it allows. An action with a condition, such as only for objects the person owns, does not count. When a group holds the role, everyone who can get into that group is ranked. Approval, MFA, or an enforced context on the role guards the path. Some roles change only security groups or only Microsoft 365 groups, and the `unified` lock tells them apart. A role scoped to an administrative unit or to one object reaches only what `applies_to` lists for it, and a role scoped to a restricted unit does reach the groups in it. If the scope was not read, the map says so and the role stays off the clear list. Global Administrator and Privileged Role Administrator are left out here, because they are already ranked for everything.

What the permission or role reaches is ranked as `managed_identity_use`, `managed_identity_attach`, or `group_path_to_role`. `permission_to_groups` names other sensitive access those groups hold. It also opens when nothing on the map is reached, as a watch item, because the map reads only the groups that hold an Entra role or Azure access it found.

`permission_to_role` ranks a permission that lets an application give itself any Entra role: `RoleManagement.ReadWrite.Directory`, `RoleAssignmentSchedule.ReadWrite.Directory`, and two that can grant the first one, `AppRoleAssignment.ReadWrite.All` and `PrivilegedAssignmentSchedule.ReadWrite.EntraAppRole`. `RoleEligibilitySchedule.ReadWrite.Directory` is ranked here too. It makes a user eligible, so the packet says the user still has to activate the role. The rule is scored as critical, and so is a person who can sign in as that application or use that identity. If a permission's name was not read, the map has only its id. The grant stays off the clear list and the map says so. Write-back does not remove any of these permissions or roles live.

`permission_to_credentials` ranks a grant that can add a secret or certificate to another application: `Application.ReadWrite.All`, `Directory.ReadWrite.All`, which Microsoft's reference also lists, and a role that allows it or can change the owners. `_apps_opened` in `rules.py` finds the strongest access each of those applications holds, including through its groups, and `reach` scores the grant by the strongest one. A managed identity is left out, because Azure manages its credentials. An agent identity has no credential of its own, so it is reached through its blueprint, with the `AgentIdentityBlueprint` permissions or a role that changes blueprints. `Directory.ReadWrite.All` does more than this, so its `broad_data_consent` finding stays beside this one.

An application is two objects: the app registration and the service principal. `_read_registrations` in `connectors.py` reads both, the owners of each, and the app instance lock, and keeps the result on the principal:

| On the principal | What it means |
| --- | --- |
| `registration_owner_ids` | Owners of the registration. Each can add a credential there, whatever the lock says |
| `credentials` in `locks` | The app instance lock covers sign-in credentials. It stops an owner of the service principal, and a role that changes only service principals. It does not stop anyone who can change the registration |
| `elsewhere` in `locks` | The registration is in another tenant. The map cannot read the publisher's lock, and the packet says so |
| `agent` in `locks` | An agent identity. The registration is its blueprint |

A tenant app management policy can block new secrets. It has no restriction that blocks new certificates, so it does not close this path and the map does not read it.

Some grants can also assign application permissions on any API except Microsoft Graph: `Application.ReadWrite.All`, Directory Writers, User Administrator, and others. `_apis_opened` lists the APIs on the map that expose a permission to every mailbox or site, or that hold sensitive data. They are named in `permission_to_credentials`, or in `permission_to_app_roles` when the role cannot add a credential.

`permission_to_users` ranks a grant that can sign in as someone else. `_people_opened` finds what each person can use, directly, through a group, through a managed identity they can run, or as an owner of an application, and scores the grant by the strongest.

| Power | From | Who it reaches |
| --- | --- | --- |
| `passwords` | Helpdesk, Password, Authentication, and User Administrator, among others | A person whose standing roles are all in that role's row of `RESETS`, Microsoft's table of who can reset passwords, and who is not a member or owner of a role-assignable group |
| `all_passwords` | `User-PasswordProfile.ReadWrite.All`, Privileged Authentication Administrator, Partner Tier2 Support | Anyone |
| `methods` | The `UserAuthenticationMethod` permissions for Temporary Access Pass and passkeys, and the authentication administrator roles | The same people. MFA alone does not hold against it, so a role whose activation asks only for MFA counts as open. Approval still holds |
| `federation` | `Domain.ReadWrite.All`, Domain Name Administrator, Security Administrator, and others | Anyone. The map does not read which domain a person is in, and the packet says so |

A person in a restricted management unit is reached only by a role scoped to that unit or by federation. A role scoped to an administrative unit reaches only the people in it. Guests are left out, because their home tenant holds their sign-in. Three points come from reading Microsoft's documentation, not from a test. An eligible role is not listed as protecting a person, so only standing roles count. The documentation disagrees on whether an application with `User-PasswordProfile.ReadWrite.All` also needs a role, so the permission alone counts. The packet for a password reset says the map did not read whether the person's sign-in needs MFA.

`permission_to_settings` ranks a grant that can remove the approval or MFA the clear list relies on: `RoleManagementPolicy.ReadWrite.Directory` for Entra roles, `RoleManagementPolicy.ReadWrite.AzureADGroup` for groups, and `Policy.ReadWrite.ConditionalAccess` or Conditional Access Administrator for an authentication context. Whoever is eligible could then activate without the check, so each role behind those settings leaves the clear list until the grant is gone. When the holder is the one who is eligible, the packet says they can remove the check on their own access. An Azure role counts for the managed identity it can use or helps attach, even when that identity's access is narrow, and then the finding is a watch item. Conditional Access counts only when the context is the one guard on the role.

A privileged role that has its own finding gets one of these as well when it reaches something on the map.

`permission_to_packages` ranks `EntitlementManagement.ReadWrite.All`, which can hand out anything in an entitlement management catalog. `read_catalogs` in `entra.py` reads what the catalogs hold when something on the map has that power. A group in a catalog is open to it even when the group can hold an Entra role. If the catalogs were not read, the finding says so and is scored as critical.

## Score

`score_path` in `ztagent/score.py` produces an integer and the factors that built it. The integer orders the backlog. It is not a probability.

Kind points are higher for principals automation can drive without stealing a person's session: an AI agent, then a service principal, then a guest, then a workload, then a person. Sensitivity and privilege still move a standing administrator up the list. A path used in the last 7 days, or opened in the last 7 days onto sensitive or broad access, gets drift and live-use points. A cold path loses points so an abandoned grant does not outrank the path an attacker would take today.

Two rules on the same grant share the path factors and add a small rule weight, so the packets stay together and the sharper action sorts first. An agent that is using a person's delegation suppresses the generic broad-consent packet on that same grant. A broad agent tool opened within 7 days suppresses it too. After day 7 the broad-consent rule takes over.

`ai_reachable` is a separate flag. It is true for agents, delegated sessions, OAuth grants, agent tools, standing privileged roles, guests reaching sensitive resources, and non-human credentials. A group grant held by a person is session-bound even when it still needs attestation.

## Decision packet

Every packet carries:

- `id`, stable as `rule:grant` or `rule:principal`
- `disposition`: auto, approve, or watch
- `score` and `score_factors`
- `ai_reachable`
- `title`, `summary`, `impact`
- `action` and `rollback`
- `evidence` copied from the graph, plus `auto_because` or `watch_because` when the charter used a threshold
- `executed`, false in this slice
- `side_effects`: the packets the fix closes, the packets it opens, and the score changes on findings that remain

The side-effect view is a simulation. The engine clones the graph, applies the proposed fix, and ranks again. Assigning Ada as owner of Legacy Sync closes the missing-owner finding, drops the unowned points on the consent and the secret, and opens the path where Ada can add a credential and use the app's directory write. Assigning Ada as sponsor of an AI agent closes the missing-sponsor finding and opens no credential path.

The ranking stays in the log. A pending gap is checked again against the mapped estate as it is now. The queue shows the current score, recommendation, and side effects. If those no longer match the ranking, the task says what the ranking recorded. A finding that is gone is retired, and authorizing it does not change the estate. A decided gap keeps the score, recommendation, and side effects the approver saw. If a fix opens a finding that the ranking did not contain, the owning agent suggests a task for it. If a finding returns after its task was accepted or denied, the owning agent opens a new request, cites the earlier decision, and leaves that decision in the log. `ztagent assess` follows the current occurrence, so the returned finding stays pending until a person decides it again. The new request can be authorized, including a second removal of the same owner. A full-task grant covers the first occurrence. A path that comes back is a new decision. A denied task is not asked again while its path is still there.

Rollback undoes the recommended action. It does not quietly substitute a stricter end state. Restoring a standing role restores the standing role.

Clear paths are grants whose principal and grant produced no packet. In the demo that set is Ada's just-in-time Global Administrator, whose activation requires approval, MFA, and a justification, and Ada's wiki read. Each PIM grant on the clear list shows what its activation requires. Nightly ETL's own grant is narrow, and the separate finding is that Ada has standing Contributor on the Azure resource that runs the managed identity. If that host link is missing, the Contributor grant stays off the clear list.

A decided path that later leaves the estate is recorded as ended, whether it was approved or denied. `ztagent assess --json` lists those records in `ended_paths`, with the decision and the time the path ended. The earlier decision stays in the log.

## Graph

Connectors construct `Principal`, `Resource`, and `Grant`. They do not reimplement rules.

A principal is a human, guest, service principal, workload, AI agent, or device. Ownership, strong authentication, attestation, human delegation, secret age, last use, and the Azure resource that hosts a managed identity sit on the principal because those facts follow the identity across grants.

A resource is an app, a data store, a directory role, or a tool, with a sensitivity. Sensitivity is an input. A later data connector can set it from labels. The demo sets it by hand.

A grant is the path: permission, mechanism, standing or just-in-time, age, last use, and an optional exception. Mechanisms are OAuth consent, directory role, group, delegated user, agent tool, and share.

## Audit log

`.ztagent/audit.jsonl` is append-only. Every suggestion, authorization request, grant, denial, rejection, and accepted task is an event. The human view is `python -m ztagent audit`. Agents use the same file as JSON:

```powershell
python -m ztagent audit --json --agent assessor --after evt-0004
```

`related_decisions` in `ztagent/auditlog.py` returns earlier grants and denials for a rule. A suggestion stores those event ids in `sources` when they already exist. The evidence agent cites the decision event for the record it asks to write.

The cartographer reads the directory only after the map is authorized. The default source is the Contoso fixture. Microsoft Graph is read when `ZT_GRAPH_TENANT`, `ZT_GRAPH_CLIENT_ID`, and `ZT_GRAPH_CLIENT_SECRET` are set. The Graph map reads every owner of a service principal and of its app registration, Entra roles with their PIM state, and the Conditional Access policies behind a PIM role. It also reads the ways into each group that holds access. It resolves app role ids to permission names, and reads `alternativeNames` for a system-assigned identity. Azure hosts and RBAC are read when `ZT_AZURE_CLIENT_ID` and `ZT_AZURE_CLIENT_SECRET` are set. That read includes role assignments inherited from a management group, subscription, or resource group, and the resources that use a user-assigned identity. The map acceptance says when the Azure resource, the RBAC assignment, or a group's membership was not read. After the ranking is accepted, the cartographer asks to read the directory again. A Contoso remap reapplies the fixes already authorized in the log. A live remap uses the tenant as it is now, so a path that returned becomes a new decision. Denying the remap stops the next read. Attestation and sensitivity labels are applied to that map. A confirmed alert is written as its own event, and the enforcer suggests from that event.

An accepted gap sets `applied` to true after the owning agent applies the authorized change. The change applied is the finding on the current estate. A full-task grant covers later tasks of that agent, and each of those tasks is applied the same way. The write names the agent's workload identity. Each identity has a sponsor, a narrow scope, and no standing administrator role. On a Graph tenant, an authorized owner removal or owner assignment is written to Graph, a removal from both the service principal and the app registration when the person owns both, and an authorized Azure role assignment removal is written when the map stored that assignment id and Azure credentials are set. One task removes one Azure assignment, the one its action names. For `managed_identity_attach` that is the right to assign the identity, and the role on the other resource stays. If the finding closed after the ranking, the task is retired and `applied` stays false.

## This slice

The demo estate in `ztagent/demo.py` is the test of the charter. `python -m ztagent requests` shows the task that is waiting. The ranked report stays hidden until a person authorizes the assessor. The five agent identities are on the mapped estate, and the charter check refuses a map in which one of them holds standing administrator access.

ZTAgent is the first principal that has to satisfy the charter.
