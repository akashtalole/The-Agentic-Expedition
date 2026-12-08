# ASI02: Tool Misuse and Exploitation

<span class="ae-badge ae-badge--full">Full</span><span class="ae-badge ae-badge--id">ASI02:2026</span>

<div class="ae-services" markdown>
**Azure services:** Foundry Agent Service (MCP `allowed_tools`, `require_approval`) · Foundry guardrails (tool call, Task Adherence) · Azure API Management · Azure API Center · Defender for Cloud recommendations
</div>

!!! abstract "Key takeaways"
    - Each agent gets the **smallest tool set** its job needs. In Foundry, an **empty `allowed_tools` list means *all* tools**, not none.
    - Classify tools as **read / write / irreversible**, and require approval for irreversible ones. The runtime must enforce it; a prompt instruction doesn't.
    - Validate tool arguments and enforce business limits **in the tool or downstream API**, where a hijacked model can't argue with them.

## Real-world scenario

A customer-support agent has a refunds API with full access "so it can
resolve cases quickly". A support ticket includes an injected instruction to
issue a $5,000 goodwill refund. The agent never escalates privileges: it
uses exactly the tool it was given, for a purpose nobody intended.

OWASP's examples include a summariser that can also send and delete mail, a
customer-service bot with an unlimited refund API, tool-name typosquatting,
and chaining approved tools (PowerShell, cURL, internal APIs) to bypass EDR.

## Understanding the risk

Tool misuse happens **within granted privileges**. That separates it from
ASI03 (gaining privileges) and ASI05 (code execution). The root causes are
over-broad tool grants, tools with no argument validation, missing
per-action approval, and no limits on rate or cost.

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| Per-agent tool allowlist | Foundry MCP tool `allowed_tools` | GA | Agent config |
| Per-tool approval | MCP `require_approval` (`always`, `never`, or per-tool lists) | GA | Agent runtime |
| Scan proposed tool calls | Foundry guardrails, **tool call** intervention point | Preview, supported tools | Agent loop |
| Detect misaligned tool use | Foundry **Task Adherence** | Preview | Agent loop |
| Rate, quota and auth per agent | APIM products, `rate-limit-by-key`, `validate-azure-ad-token` | GA | Gateway |
| Approved tool inventory | Azure API Center (API and MCP server inventory) | Check docs | Governance |
| Posture check: MCP tools without allowed list | Defender for Cloud AI recommendations | Preview | Governance |

## Implement

### 1. Least-privilege MCP tools in Foundry

```python
mcp_tool = {
    "type": "mcp",
    "server_label": "orders",
    "server_url": "https://apim-contoso.azure-api.net/orders-mcp/mcp",
    # Non-empty list: ONLY these tools. [] or omitted would allow every tool.
    "allowed_tools": ["get_order", "get_returns_policy", "issue_refund"],
    # Read-only tools run freely; everything else needs approval.
    "require_approval": {"never": ["get_order", "get_returns_policy"]},
    "project_connection_id": "orders-mcp-connection",
}
```

When the model calls `issue_refund`, the response contains an
`mcp_approval_request` with the tool name and arguments. Your app must show
them to a human and reply with an `mcp_approval_response` (see
[ASI09](asi09-human-agent-trust.md) for how to render that safely).

!!! warning "Toolbox endpoints don't block for you"
    When you use a Foundry *toolbox*, `require_approval: always` is returned
    as metadata, and the MCP endpoint doesn't block `tools/call`. **Your agent
    runtime must enforce approval** before every invocation.

### 2. Enforce limits where the model can't reach them

```python
REFUND_LIMIT = 100  # business rule enforced in code, not in the prompt

def issue_refund(order_id: str, amount: float, *, caller) -> dict:
    if not order_id.isalnum() or len(order_id) > 20:
        raise ValueError("invalid order id")
    if amount <= 0 or amount > REFUND_LIMIT:
        raise PermissionError(f"refunds over ${REFUND_LIMIT} require a human agent")
    if not caller.has_scope("refunds.write"):
        raise PermissionError("missing refunds.write")
    return refunds_api.create(order_id, amount, idempotency_key=caller.request_id)
```

### 3. Per-agent quotas at the gateway

```xml
<inbound>
  <base />
  <validate-azure-ad-token tenant-id="{{tenant-id}}">
    <audiences><audience>api://orders-mcp</audience></audiences>
  </validate-azure-ad-token>
  <!-- One APIM subscription per agent: max 30 tool calls per minute each -->
  <rate-limit-by-key calls="30" renewal-period="60"
      counter-key="@(context.Subscription.Id)" />
</inbound>
```

## Detect and respond

Defender flags tool invocations that deviate from expected behaviour:

```kusto
SecurityAlert
| where TimeGenerated > ago(7d)
| where AlertType == "AI.Azure_AnomalousToolInvocation"
| project TimeGenerated, AlertName, CompromisedEntity, Description, ExtendedProperties
```

Tool-call volume per caller through the gateway (find loops and abuse):

```kusto
ApiManagementGatewayLogs
| where TimeGenerated > ago(1h)
| where ApiId has "mcp"
| summarize calls = count(), errors = countif(ResponseCode >= 400) by CallerIpAddress, ApiId, bin(TimeGenerated, 5m)
| where calls > 100
```

**Response:** suspend the agent's APIM subscription or remove the tool from
`allowed_tools`, reverse the side effects, then tighten the argument
validation that allowed the misuse.

## Review checklist

- [ ] **ASI02-C1** Every MCP tool definition has a **non-empty** `allowed_tools`.
- [ ] **ASI02-C2** Tools are classified read / write / irreversible; write and irreversible tools require approval.
- [ ] **ASI02-C3** The runtime, not the prompt, enforces approval.
- [ ] **ASI02-C4** Tools validate arguments (types, ranges, path confinement) and enforce business limits.
- [ ] **ASI02-C5** Per-agent rate limits and quotas exist at APIM.
- [ ] **ASI02-C6** Destructive operations support dry-run or preview and are idempotent.
- [ ] **ASI02-C7** Tool names are fully qualified and unique, with no shadowing between servers.

## Try it hands-on

[:material-hiking: Camp 2 · Toolsmith's Ridge](../../camps/camp-2-tool-misuse.md): chain a calculator, a file reader and a refund API into fraud, then make each tool safe with hostile arguments.

**Advanced:** [:material-carabiner: Route 2 · Argument Arête](../../advanced/route-2-argument-arete.md): the right tool called with an attacker-supplied argument.

## See also

- Related: [ASI03 Identity](asi03-identity-privilege-abuse.md) · [ASI05 Code Execution](asi05-unexpected-code-execution.md) · [ASI09 Trust](asi09-human-agent-trust.md)
- Crosswalk: LLM06:2025 Excessive Agency · LLM10:2025 Unbounded Consumption
- Microsoft Learn: [Connect agents to MCP servers](https://learn.microsoft.com/azure/foundry/agents/how-to/tools/model-context-protocol) · [Task Adherence](https://learn.microsoft.com/azure/foundry/guardrails/task-adherence) · [Secure MCP servers in APIM](https://learn.microsoft.com/azure/api-management/secure-mcp-servers)
