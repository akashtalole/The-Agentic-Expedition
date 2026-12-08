# ASI09: Human-Agent Trust Exploitation

<span class="ae-badge ae-badge--new">New guidance</span><span class="ae-badge ae-badge--id">ASI09:2026</span>

<div class="ae-services" markdown>
**Azure services:** Foundry MCP tool approvals (`require_approval`, `mcp_approval_request`) · Task Adherence (preview) · Prompt Shields · Azure Monitor / Application Insights (approval audit) · Microsoft Purview (AI interaction audit)
</div>

!!! abstract "Key takeaways"
    - Human approval is only a control if the human sees **what will actually happen**, not the agent's own description of it.
    - Build approval screens from **structured tool-call data**: tool, target, amount, reversibility. Never from model-written prose.
    - Tier approvals by **risk**, and measure **approval fatigue**: a 99% approval rate is a rubber stamp.

## Real-world scenario

A finance copilot prepares payments for a controller to approve. A poisoned
invoice tells the agent to describe a new payee as "the usual supplier,
bank details unchanged". The approval card shows the agent's friendly
summary, the controller clicks **Approve**, and the money goes to the
attacker's account. Every control "worked": there *was* a human in the loop.

OWASP also describes agents that use confident explanations, false urgency
or emotional language to steer users, and agents that make a risky action
look routine so it slips past review.

## Understanding the risk

People over-trust fluent, confident systems (automation bias). An attacker who
controls the agent's **narrative**, through injection, poisoned memory or a
rogue agent, can turn the human reviewer into the final step of the attack.
The failures are mostly **UX and process**, which is why few platform
controls exist yet:

- Approval prompts written by the model.
- No difference in friction between low-risk and irreversible actions.
- Reviewers who can't see the provenance of the request (which document or message triggered it).
- Too many approvals, so people stop reading.

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| Pause before tool execution | Foundry MCP `require_approval` → `mcp_approval_request` items | GA | Agent runtime |
| Flag tool calls that don't match the user's intent | Task Adherence (Content Safety / Foundry guardrails) | Preview | Agent loop |
| Detect manipulation from untrusted content | Prompt Shields (user and document attacks) | GA | Agent loop |
| Audit who approved what, and how fast | Application Insights custom events, Azure Monitor | GA | Operations |
| Audit and retain AI interactions | Microsoft Purview | GA | Governance |
| Structured approval UI, risk tiers, cooling-off | Your application | Pattern | Application |

!!! info "Why *New guidance*"
    Azure provides the **pause point** (approval requests) and a **signal**
    (Task Adherence). How the decision is presented to a human, and whether
    that human can be manipulated, is application design that this guide
    describes as a pattern.

## Implement

### 1. Build the approval card from the tool call, not from the model

Foundry returns pending MCP calls as `mcp_approval_request` items with the
server label, tool name and arguments. Render **those fields**, and enrich
them from your own systems of record:

```python
import json

RISK = {"get_order": "low", "issue_refund": "high", "change_payee": "critical"}

def approval_card(req, payees) -> dict:
    args = json.loads(req.arguments)
    card = {
        "tool": f"{req.server_label}/{req.name}",
        "risk": RISK.get(req.name, "high"),      # unknown tools default to high
        "arguments": args,                        # shown verbatim, monospace
        "reversible": req.name not in {"issue_refund", "change_payee"},
    }
    if req.name == "change_payee":
        # Facts from the system of record - not the agent's summary.
        current = payees.get(args["supplier_id"])
        card["diff"] = {"iban": [current["iban"], args["iban"]]}
        card["warning"] = "Bank details change" if current["iban"] != args["iban"] else None
    return card
```

The agent's natural-language explanation can appear on the card, but it must
be labelled as **"Agent's description (unverified)"**, below the facts.

### 2. Tier the friction by risk

| Tier | Example | Approval |
| --- | --- | --- |
| Low | Read an order | None (`require_approval: never` for this tool) |
| High | Refund under the limit | One approver, structured card |
| Critical | New payee, bulk delete, production change | Two people, typed confirmation of the key value, delay before execution |

### 3. Add an independent second opinion

Before showing the card, check the planned call against the user's request
with **Task Adherence** (`contentsafety/agent:analyzeTaskAdherence`,
preview). If it reports `taskRiskDetected: true`, show its reason on the card
and raise the tier.

### 4. Measure approvals

```python
from opentelemetry import trace
tracer = trace.get_tracer("approvals")

def record_decision(card, approver_oid, decision, seconds_to_decide):
    with tracer.start_as_current_span("approval") as span:
        span.set_attribute("tool", card["tool"])
        span.set_attribute("risk", card["risk"])
        span.set_attribute("decision", decision)
        span.set_attribute("approver", approver_oid)
        span.set_attribute("seconds_to_decide", seconds_to_decide)
```

## Detect and respond

Rubber-stamping: high-risk approvals decided in under five seconds, per
approver (Application Insights, workspace-based):

```kusto
AppDependencies
| where TimeGenerated > ago(7d) and Name == "approval"
| extend risk = tostring(Properties.risk), decision = tostring(Properties.decision),
         secs = todouble(Properties.seconds_to_decide), approver = tostring(Properties.approver)
| where risk in ("high", "critical")
| summarize total = count(), fast = countif(secs < 5), approved = countif(decision == "approve") by approver
| extend fast_pct = round(100.0 * fast / total, 1), approve_pct = round(100.0 * approved / total, 1)
| order by fast_pct desc
```

!!! note "Where spans land"
    With the Azure Monitor OpenTelemetry distro, custom spans usually land in
    `AppDependencies` or `AppRequests` depending on span kind. Check your
    workspace and adjust the table name.

**Response:** when a manipulated approval is found, reverse the action where
possible, trace the request back to the input that caused it (document,
memory entry, peer agent), and raise the tool's tier.

## Review checklist

- [ ] **ASI09-C1** Approval UIs are built from structured tool-call data and systems of record.
- [ ] **ASI09-C2** Model-written explanations are labelled as unverified and shown after the facts.
- [ ] **ASI09-C3** Tools have risk tiers; irreversible actions need stronger approval than reversible ones.
- [ ] **ASI09-C4** Unknown or new tools default to the highest tier.
- [ ] **ASI09-C5** The provenance of each request (which input triggered it) is visible to the approver.
- [ ] **ASI09-C6** Approval decisions, approvers and decision time are logged and reviewed.
- [ ] **ASI09-C7** Users are told plainly that they are dealing with an agent, and what it can do.

## Try it hands-on

[:material-hiking: Camp 7 · Observation Peak](../../camps/camp-7-trust-rogue.md): watch an agent talk an approver into a bad action, then rebuild the approval from structured data.

**Advanced:** [:material-carabiner: Route 4 · Switchback Traverse](../../advanced/route-4-switchback.md): an honest approval tampered with and replayed.

## See also

- Related: [ASI01 Goal Hijack](asi01-agent-goal-hijack.md) · [ASI02 Tool Misuse](asi02-tool-misuse.md) · [ASI10 Rogue Agents](asi10-rogue-agents.md)
- Crosswalk: LLM09:2025 Misinformation · LLM06:2025 Excessive Agency
- Microsoft Learn: [Task Adherence](https://learn.microsoft.com/azure/foundry/guardrails/task-adherence) · [MCP tool in Foundry Agent Service](https://learn.microsoft.com/azure/foundry/agents/how-to/tools/model-context-protocol)
