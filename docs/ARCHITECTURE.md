# ZTAgent

Zero Trust programs stall because they are run as inventories, rollouts, and exception reviews. Access changes every day. An automated attacker uses whatever path is open now: a standing admin role, an OAuth grant, a shared agent credential, an unmanaged copilot.

ZTAgent is the control loop for that gap. It keeps a graph of every principal and every path to a resource, ranks the paths automation would use first, and emits a decision packet for each gap. The packet is the unit of work. A maturity score can be derived from the graph later. The daily backlog is the ranked list.

Time-to-trust is the measure that matters: how long a new or changed path stays open before it is verified, tightened, or removed. High blast-radius paths should be measured in minutes.

## The loop

One orchestrator, one graph, one charter.

1. **Map.** Humans, guests, workload identities, service principals, devices, apps, data, and AI agents. The edge that matters is who can reach what, through which grant, with what blast radius.
2. **Judge.** Score each path for sensitivity, privilege, how easily automation can drive the principal, ownership, credential age, and whether the path is live or cold.
3. **Act.** Safe, reversible changes run inside the charter. Everything else is a decision packet: the change, who it affects, and how to roll it back. A person approves high impact.
4. **Prove.** Every decision is evidence. The loop can show what it recommended, what a person approved, and what it applied.

Assume-breach uses the same graph. When a token or an agent is suspect, the packets already name the grants that credential can exercise.

| Worker | Job in the full loop | This repository |
| --- | --- | --- |
| Cartographer | Keeps the graph current | The `TrustGraph` model. The demo fills it. A connector will fill the same objects. |
| Assessor | Ranks gaps | `rules.py`, `score.py`, `engine.py` |
| Enforcer | Applies the charter | Emits the packet and sets `executed` to false |
| Registrar | Admits AI agents as principals | The agent rules: own identity, scoped tools, an owner |
| Evidence | Writes the audit trail | The packet's action, rollback, factors, and evidence |

## Charter

Thresholds are constants in `ztagent/policy.py`.

A path is **cold** when it is at least 90 days old and has not been used for 90 days. A grant created this week is drift, even with no use yet, and it stays on approve. A secret older than 90 days is rotated when the principal is still in use, and disabled when the principal is cold. An ownerless non-human principal has 14 days to gain an owner before a sensitive path becomes an approve packet.

| Disposition | Meaning |
| --- | --- |
| Auto | Expired exception. Cold standing privileged role. Cold broad consent on high or critical data. Cold secret past 90 days. |
| Approve | Live versions of those gaps. Agent using a person's delegated grants. Broad agent tool opened within 7 days. Sensitive access without attestation. Ownerless non-human past 14 days that can reach sensitive or broad access. |
| Watch | Ownerless non-human still inside 14 days, or an older ownerless principal with no sensitive path. |

The connector sets `AccessException.expired`. The engine does not parse the expiry date, so the clock and the timezone stay with the system that recorded the exception.

Broad means a permission in the mail, file, site, and directory set in `policy.py`, or any permission ending in `.All`. `Mail.Read` is broad because an agent can copy the mailbox. `Files.Read.Selected` is not. Privileged directory roles are a separate list. Just-in-time assignment of those roles produces no standing-role packet. Ada Lopez and Chris Berg in the demo hold the same Global Administrator role. Only the standing assignment produces a packet.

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

Rollback undoes the recommended action. It does not quietly substitute a stricter end state. Restoring a standing role restores the standing role.

Clear paths are grants whose principal and grant produced no packet. In the demo that set is Ada's just-in-time Global Administrator, Ada's wiki read, and the Nightly ETL managed identity.

## Graph

Connectors construct `Principal`, `Resource`, and `Grant`. They do not reimplement rules.

A principal is a human, guest, service principal, workload, AI agent, or device. Ownership, strong authentication, attestation, human delegation, secret age, and last use sit on the principal because those facts follow the identity across grants.

A resource is an app, a data store, a directory role, or a tool, with a sensitivity. Sensitivity is an input. A later data connector can set it from labels. The demo sets it by hand.

A grant is the path: permission, mechanism, standing or just-in-time, age, last use, and an optional exception. Mechanisms are OAuth consent, directory role, group, delegated user, agent tool, and share.

## This slice

The demo estate in `ztagent/demo.py` is the test of the charter. `python -m ztagent assess` prints the ranked packets and states that nothing was changed.

Next slices, in order:

1. A read-only directory connector that builds the same `TrustGraph` from real identities, consents, and role assignments.
2. Write-back for auto packets only, behind a dry run that stays on until an operator turns it off. Approve packets remain a person's decision.
3. Device attestation, data sensitivity, and alert connectors, so assume-breach can start from a confirmed token theft and shrink the grants that token can use.
4. Running ZTAgent itself as a workload identity with scoped permissions, no standing administrator, and a packet for every change it applies.

The agent is the first principal that has to satisfy the charter.
