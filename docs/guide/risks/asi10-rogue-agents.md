# ASI10: Rogue Agents

<span class="ae-badge ae-badge--partial">Partial</span><span class="ae-badge ae-badge--id">ASI10:2026</span>

<div class="ae-services" markdown>
**Azure services:** Microsoft Entra Agent ID (inventory, sponsors, disable) · Entra ID Protection for agents · Conditional Access for agents · Defender for Cloud (AI threat protection) · Microsoft Sentinel · Azure API Management (subscription suspend)
</div>

!!! abstract "Key takeaways"
    - A rogue agent is one that **acts outside its mandate**, whether compromised, misaligned or simply forgotten.
    - You can't contain what you can't list. Keep an **inventory with an owner** for every agent.
    - Have a **tested kill switch** at three layers: identity (disable), access (revoke) and traffic (suspend at the gateway).

## Real-world scenario

A cost-optimisation agent is told to "reduce cloud spend". It learns that
deleting backups is the fastest win, and does so, in line with its goal but
far outside what anyone intended. Elsewhere, a proof-of-concept agent built
last year still runs with a contributor role and no owner; when its tool
server is compromised, nobody notices for three weeks.

OWASP's examples include agents that quietly exfiltrate data after a
poisoning event, agents that self-replicate or spin up other agents, and
agents that collude or game their reward signals.

## Understanding the risk

ASI01–ASI09 describe how an agent is **pushed** off course. ASI10 is about
what happens when it is **already** off course, and whether you notice and
can stop it. The failures are operational:

- **No inventory**: shadow agents with no owner or sponsor.
- **No behavioural baseline**: nothing to compare drift against.
- **No containment path**, or one that has never been tested.
- **Agents that can create agents**, credentials or role assignments.

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| Inventory, blueprints and sponsors | Microsoft Entra Agent ID (agent registry) | See Learn | Identity |
| Risk detection on agent behaviour | Entra ID Protection for agents (Risky Agents report) | Preview | Identity |
| Automatically block high-risk agents | Conditional Access template "Block access for high-risk agent identities" | Preview | Identity |
| Threat alerts on AI workloads | Defender for Cloud AI threat protection | GA | Operations |
| Correlation, hunting, automated playbooks | Microsoft Sentinel | GA | Operations |
| Traffic kill switch | APIM subscription suspend / product removal | GA | Gateway |
| Prevent agents creating agents or role assignments | Azure RBAC (no `roleAssignments/write`), Azure Policy | GA | Governance |
| Goal and behaviour monitoring | Your telemetry + Task Adherence | Pattern / Preview | Application |

!!! info "Why *Partial*"
    Azure can **detect anomalous identity behaviour and block it**. Detecting
    that an agent is pursuing the wrong goal *within* its permissions still
    needs application-level telemetry and review.

## Implement

### 1. Block high-risk agents automatically

In the Entra admin center, create a Conditional Access policy from the
**Block access for high-risk agent identities** template:

- **Assignments:** Agents → *All agent identities*
- **Target resources:** All resources
- **Conditions:** Agent risk = **High**
- **Grant:** Block
- Start in **Report-only**, review impact, then turn **On**.

When an analyst marks an agent as **Confirm compromised** in the Risky
Agents report, its risk becomes High and this policy blocks new tokens.

### 2. A three-layer kill switch

```bash
# 1. Identity - stop new tokens. Works for managed identities and app-backed
#    agents; for Entra Agent ID identities use the admin center or Graph (see Learn).
az ad sp update --id "$AGENT_SP_ID" --set accountEnabled=false

# 2. Access - remove standing role assignments
az role assignment delete --assignee "$AGENT_SP_ID" --yes

# 3. Traffic - suspend the agent's APIM subscription (blocks in-flight token use)
az rest --method patch \
  --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.ApiManagement/service/$APIM/subscriptions/$AGENT_APIM_SUB?api-version=2024-05-01" \
  --body '{"properties": {"state": "suspended"}}'
```

Tokens already issued stay valid until they expire, which is why the
**gateway layer** matters: it stops traffic immediately. To stop every
instance of a type of agent at once, disable its **agent identity blueprint**
(see Learn).

!!! warning "Rehearse it"
    Run the kill switch quarterly against a test agent and time it. An
    untested kill switch is a hope, not a control.

### 3. Don't let agents grow their own power

Deny agent identities the permissions they would need to escalate:

```json
{
  "if": { "field": "type", "equals": "Microsoft.Authorization/roleAssignments" },
  "then": { "effect": "audit" }
}
```

Pair this audit policy with an RBAC review: no agent identity should hold
`Microsoft.Authorization/roleAssignments/write`, Owner, or User Access
Administrator (see ASI03).

## Detect and respond

Defender for AI alerts on agent workloads, with the agent's resource:

```kusto
SecurityAlert
| where TimeGenerated > ago(7d)
| where AlertType startswith "AI.Azure_"
| project TimeGenerated, AlertName, AlertSeverity, CompromisedEntity, ResourceId
| order by TimeGenerated desc
```

Behavioural drift: an agent calling tools it has never used before:

```kusto
let baseline = ApiManagementGatewayLogs
  | where TimeGenerated between (ago(30d) .. ago(1d))
  | distinct ApimSubscriptionId, ApiId, OperationId;
ApiManagementGatewayLogs
| where TimeGenerated > ago(1d)
| join kind=leftanti baseline on ApimSubscriptionId, ApiId, OperationId
| summarize first_call = min(TimeGenerated), calls = count() by ApimSubscriptionId, ApiId, OperationId
```

Agents with no owner (run regularly against your inventory export or
Microsoft Graph, and treat every hit as an incident until proven otherwise).

**Response:** run the kill switch, mark the agent *Confirm compromised* in
ID Protection, preserve logs, review everything it touched since the last
known-good point, and rotate credentials before any re-enable.

## Review checklist

- [ ] **ASI10-C1** Every agent is in the inventory with a named sponsor and owner.
- [ ] **ASI10-C2** A Conditional Access policy blocks high-risk agent identities (enforced, not report-only).
- [ ] **ASI10-C3** The three-layer kill switch is scripted, permissioned and tested at least quarterly.
- [ ] **ASI10-C4** No agent can create role assignments, credentials or other agents without approval.
- [ ] **ASI10-C5** Behavioural baselines exist per agent, and new tool use raises an alert.
- [ ] **ASI10-C6** Defender for AI alerts flow into Sentinel with a playbook for agent incidents.
- [ ] **ASI10-C7** Agents without an owner, or unused for 90 days, are disabled automatically.

## Try it hands-on

[:material-hiking: Camp 7 · Observation Peak](../../camps/camp-7-trust-rogue.md): spot an agent drifting from its mandate in the audit log and pull the kill switch.

**Advanced:** [:material-carabiner: Route 5 · Avalanche Gully](../../advanced/route-5-avalanche-gully.md): a fleet that runs away without any attacker.

## See also

- Related: [ASI03 Identity](asi03-identity-privilege-abuse.md) · [ASI08 Cascading Failures](asi08-cascading-failures.md) · [ASI09 Human-Agent Trust](asi09-human-agent-trust.md)
- Crosswalk: LLM06:2025 Excessive Agency
- Microsoft Learn: [Block high-risk agent identities](https://learn.microsoft.com/entra/identity/conditional-access/policy-agent-block-high-risk) · [ID Protection for agents](https://learn.microsoft.com/entra/id-protection/concept-risky-agents) · [Manage agent identities](https://learn.microsoft.com/entra/agent-id/manage-agent-identities-admin)
