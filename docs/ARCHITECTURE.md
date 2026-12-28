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

A path is **cold** when it is at least 90 days old and has not been used for 90 days. A grant created this week is drift, even with no use yet, and it stays on approve. A secret older than 90 days is rotated when the principal is still in use, and disabled when the principal is cold. An ownerless non-human principal has 14 days to gain an owner before a sensitive path becomes an approve packet. An AI agent is accountable when it has a sponsor. A sponsor answers for the agent and cannot add its credentials. An owner can.

| Recommendation | What the agent tells the person |
| --- | --- |
| Auto | Expired exception. Cold standing privileged role. Cold broad consent on high or critical data. Cold secret past 90 days. The agent recommends authorizing the change. |
| Approve | Live versions of those gaps. Agent using a person's delegated grants. Broad agent tool opened within 7 days. Sensitive access without attestation. Ownerless non-human past 14 days that can reach sensitive or broad access. |
| Watch | Ownerless non-human still inside 14 days, or an older ownerless principal with no sensitive path. |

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
| `not_enforced` | Every policy that targets it is off, in report-only mode, leaves the person out, or asks only for something weaker, such as terms of use | Yes |
| `unevaluated` | A policy depends on a condition, control, or membership the map cannot evaluate, such as sign-in risk or a trusted location | Yes |
| `unread` | The policies were not read | Yes |

With `OR`, a policy counts as its weakest option. A policy scoped to a directory role does not apply through the role being activated, because the person does not hold it yet. When a group is eligible, each member is checked. Approval or MFA set in PIM keeps the grant clear whatever the context says. PIM can accept MFA from earlier in the session, and the clear list says so unless approval is required or the policy asks for a new sign-in every time.

`read_directory_roles` in `entra.py` reads Entra role assignments, PIM eligibility, PIM activations, and the PIM settings for each role from Graph. A role that is both assigned and activated stays standing. A role scoped to an administrative unit is a separate resource. PIM settings for an Entra role cover the role everywhere, so the preview names every other holder. A tenant read that fails is listed in `TrustGraph.unread`, and the map says so. Eligibility for membership in a group, through PIM for Groups, is not read.

A group that holds Azure access has its members read from Graph with `transitiveMembers`, so members of nested groups count. A user who is not on the map yet is added as a person. Each member is ranked through the group, and the packet names the group. Removing the group's assignment ends it for every member, so the preview names the other members, and a full-task grant leaves that fix for a person. If membership cannot be read, the group finding stays.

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

The ranking stays in the log. A pending gap is checked again against the mapped estate as it is now. The queue shows the current score, recommendation, and side effects. If those no longer match the ranking, the task says what the ranking recorded. A finding that is gone is retired, and authorizing it does not change the estate. A decided gap keeps the score, recommendation, and side effects the approver saw. If a fix opens a finding that the ranking did not contain, the owning agent suggests a task for it. If a finding returns after its task was accepted, the owning agent opens a new request, cites the earlier decision, and leaves that decision in the log. `ztagent assess` follows the current occurrence, so the returned finding stays pending until a person decides it again. The new request can be authorized, including a second removal of the same owner. A full-task grant covers the first occurrence. A path that comes back is a new decision.

Rollback undoes the recommended action. It does not quietly substitute a stricter end state. Restoring a standing role restores the standing role.

Clear paths are grants whose principal and grant produced no packet. In the demo that set is Ada's just-in-time Global Administrator, whose activation requires approval, MFA, and a justification, and Ada's wiki read. Each PIM grant on the clear list shows what its activation requires. Nightly ETL's own grant is narrow, and the separate finding is that Ada has standing Contributor on the Azure resource that runs the managed identity. If that host link is missing, the Contributor grant stays off the clear list.

A decided path that later leaves the estate is recorded as ended. `ztagent assess --json` lists those records in `ended_paths`, with the decision and the time the path ended. The earlier approval stays in the log.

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

The cartographer reads the directory only after the map is authorized. The default source is the Contoso fixture. Microsoft Graph is read when `ZT_GRAPH_TENANT`, `ZT_GRAPH_CLIENT_ID`, and `ZT_GRAPH_CLIENT_SECRET` are set. The Graph map reads every owner, Entra roles with their PIM state, and the Conditional Access policies behind a PIM role. It resolves app role ids to permission names, and reads `alternativeNames` for a system-assigned identity. Azure hosts and RBAC are read when `ZT_AZURE_CLIENT_ID` and `ZT_AZURE_CLIENT_SECRET` are set. That read includes role assignments inherited from a management group, subscription, or resource group, and the resources that use a user-assigned identity. The map acceptance says when the Azure resource, the RBAC assignment, or a group's membership was not read. After the ranking is accepted, the cartographer asks to read the directory again. A Contoso remap reapplies the fixes already authorized in the log. A live remap uses the tenant as it is now, so a path that returned becomes a new decision. Denying the remap stops the next read. Attestation and sensitivity labels are applied to that map. A confirmed alert is written as its own event, and the enforcer suggests from that event.

An accepted gap sets `applied` to true after the owning agent applies the authorized change. The change applied is the finding on the current estate. A full-task grant covers later tasks of that agent, and each of those tasks is applied the same way. The write names the agent's workload identity. Each identity has a sponsor, a narrow scope, and no standing administrator role. On a Graph tenant, an authorized owner removal or owner assignment is written to Graph, and an authorized Azure role assignment removal is written when the map stored that assignment id and Azure credentials are set. If the finding closed after the ranking, the task is retired and `applied` stays false.

## This slice

The demo estate in `ztagent/demo.py` is the test of the charter. `python -m ztagent requests` shows the task that is waiting. The ranked report stays hidden until a person authorizes the assessor. The five agent identities are on the mapped estate, and the charter check refuses a map in which one of them holds standing administrator access.

ZTAgent is the first principal that has to satisfy the charter.
