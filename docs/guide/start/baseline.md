# Minimum safe baseline

Ten controls every agent on Azure should have **before** it gets production
access. Each control is cheap to adopt and blocks a whole class of incident.
If an agent can't meet one, record the exception and an owner.

| # | Control | Why | Azure implementation | Risks |
| --- | --- | --- | --- | --- |
| B1 | **Every agent has its own identity**, with no shared keys | Attribution and least privilege start here | Microsoft Entra Agent ID or a user-assigned managed identity per agent | ASI03, ASI10 |
| B2 | **No secrets in code, prompts or config** | Prompts and configs leak | Managed identity → Key Vault (RBAC mode), secret-scoped role assignments | ASI03 |
| B3 | **Tool allowlist per agent**, explicit and reviewed | An empty or wildcard list grants everything | Foundry MCP `allowed_tools` (non-empty!), APIM products per agent | ASI02, ASI04 |
| B4 | **Human approval for irreversible tools** | Last line of defence for destructive actions | MCP `require_approval`, enforced by the runtime | ASI02, ASI09 |
| B5 | **Untrusted content is scanned and spotlighted** | Indirect prompt injection is the #1 entry point | Prompt Shields document attacks, Foundry guardrails at tool response | ASI01, ASI06 |
| B6 | **Generated code runs only in a sandbox with egress disabled** | Text-to-code is text-to-RCE | Container Apps dynamic sessions, `EgressDisabled` | ASI05 |
| B7 | **All model and tool traffic goes through a gateway** | One place for auth, quotas, safety and logs | Azure API Management as AI gateway | ASI02, ASI07, ASI08 |
| B8 | **Token and request budgets per agent** | Stops loops, runaway cost and denial of wallet | APIM `llm-token-limit`, `rate-limit-by-key` | ASI08 |
| B9 | **Prompts, tool calls and approvals are logged** | You cannot investigate what you didn't record | APIM LLM/MCP logs → Log Analytics; Application Insights tracing | All |
| B10 | **A tested kill switch** | Rogue or hijacked agents must stop in minutes | Disable the agent identity or blueprint, revoke role assignments, suspend the APIM subscription | ASI10 |

## Quick self-assessment

- [ ] B1 Every agent in the inventory maps to exactly one identity, with a named sponsor.
- [ ] B2 `git grep` for keys and connection strings finds nothing; Key Vault uses RBAC mode.
- [ ] B3 No agent has an empty `allowed_tools` list or a wildcard tool grant.
- [ ] B4 Every tool is classified as read, write or irreversible; irreversible ones require approval.
- [ ] B5 Document-attack detection is **on** (it is off by default for documents).
- [ ] B6 No `eval`/`exec`/shell-out exists in agent code outside a sandbox.
- [ ] B7 Agents can't reach model endpoints directly (private endpoints, or public access disabled).
- [ ] B8 Budgets are set, and someone gets alerted when they're hit.
- [ ] B9 Logs land in a workspace the agent identity cannot write to or delete.
- [ ] B10 The kill-switch runbook was exercised in the last 90 days.

## Control by control

Each control below says what good looks like, how to check it, the gaps
teams most often leave, and where to practise it in the workshop. Commands
assume the Azure CLI is signed in and that `$RG`, `$AGENT_PRINCIPAL_ID` and
the resource names are set for your environment.

### B1 · One identity per agent

**What good looks like:** the agent inventory and the identity list match
one to one. Each identity has a named human sponsor, a purpose and the
resource scopes it needs, and nothing else. Two agents never share an
identity, even if they "do the same thing".

```bash
# Every role the agent's identity holds, at every scope
az role assignment list --assignee "$AGENT_PRINCIPAL_ID" --all -o table

# User-assigned managed identities in the agent resource group
az identity list -g "$RG" --query "[].{name:name, principalId:principalId}" -o table
```

**Common gaps**

- A single "ai-platform" managed identity reused by every agent, so the logs can't say which agent did what and the kill switch stops them all.
- The identity holds a broad role (Contributor on the resource group) because it was easier than finding the data-plane role.
- No sponsor: when the team that built the agent moves on, nobody owns its access review.

**Practise it:** [Camp 3](../../camps/camp-3-identity.md) ·
**Deep dive:** [ASI03](../risks/asi03-identity-privilege-abuse.md)

### B2 · No secrets in code, prompts or config

**What good looks like:** the agent authenticates with its managed identity
everywhere it can. Where a secret is unavoidable (a third-party API key), it
lives in Key Vault in RBAC mode, and only that agent's identity can read
that one secret. Model endpoints have key authentication switched off.

```bash
# Key Vault uses Azure RBAC, not access policies (expect: true)
az keyvault show -n "$KV" --query properties.enableRbacAuthorization

# Foundry / Azure AI services accept only Entra tokens (expect: true)
az cognitiveservices account show -n "$AI" -g "$RG" --query properties.disableLocalAuth

# Nothing that looks like a key in the repo
git grep -nIE '(api[_-]?key|secret|password|AccountKey=|sig=)' -- ':!*.md'
```

**Common gaps**

- A key pasted into a system prompt "temporarily", which the model will happily repeat when asked.
- Disabling local auth and assuming it applied instantly. Microsoft documents that the gateway can keep accepting old keys for minutes to hours; confirm with a request that returns 401.
- A vault-wide *Key Vault Secrets User* assignment instead of a per-secret one.

**Practise it:** [Camp 3](../../camps/camp-3-identity.md) ·
**Deep dive:** [ASI03](../risks/asi03-identity-privilege-abuse.md)

### B3 · Tool allowlist per agent

**What good looks like:** every agent declares the exact tools it may call,
the list is reviewed like code, and the same list is enforced a second time
outside the agent (an APIM product per agent that exposes only those
operations). New tools come only from an approved inventory such as API
Center.

```python
mcp_tool = {
    "type": "mcp",
    "server_label": "orders",
    "server_url": "https://apim-contoso.azure-api.net/orders-mcp/mcp",
    "allowed_tools": ["get_order", "get_returns_policy"],  # never [] or omitted
}
```

**Common gaps**

- `allowed_tools` left empty or omitted. In Foundry that means **every** tool the server exposes, including ones added later.
- The allowlist names a tool but not the server, so a look-alike server with the same tool name is accepted.
- No pinning: the server's tool *descriptions* change after review (a rug pull) and nobody notices.

**Practise it:** [Camp 2](../../camps/camp-2-tool-misuse.md), [Camp 4](../../camps/camp-4-supply-chain.md) ·
**Deep dive:** [ASI02](../risks/asi02-tool-misuse.md), [ASI04](../risks/asi04-supply-chain.md)

### B4 · Human approval for irreversible tools

**What good looks like:** every tool is classified **read**, **write** or
**irreversible** (payments, deletions, external messages, permission
changes). Irreversible tools need an approval that the *runtime* enforces,
that shows the real arguments, and that is bound to that exact call so it
can't be replayed or reused.

| Class | Examples | Default |
| --- | --- | --- |
| Read | search, get_order, list_files | Runs freely, logged |
| Write | create_ticket, update_draft | Runs, logged, limited by budget |
| Irreversible | issue_refund, send_email, delete_*, grant_access | Human approval per call |

**Common gaps**

- Approval requested in the system prompt ("always ask before refunding"). A hijacked model ignores it.
- An approval card that shows the model's summary instead of the actual arguments.
- Approvals that aren't bound to the call: approve one $20 refund, replay it for $2,000.
- Approval fatigue: if reviewers approve 200 cards a day, the control has already failed. Reduce the volume before adding reviewers.

**Practise it:** [Camp 2](../../camps/camp-2-tool-misuse.md), [Camp 7](../../camps/camp-7-trust-rogue.md), [Route 4](../../advanced/route-4-switchback.md) ·
**Deep dive:** [ASI09](../risks/asi09-human-agent-trust.md)

### B5 · Untrusted content is scanned and spotlighted

**What good looks like:** anything that didn't come from the user or the
system (web pages, emails, documents, tool results, other agents' output)
is passed through Prompt Shields document-attack detection and clearly
delimited before it reaches the model. Tool calls planned from that content
are treated as tainted.

```xml
<llm-content-safety backend-id="content-safety-backend" shield-prompt="true" />
```

**Common gaps**

- Prompt Shields enabled for the user prompt only. Document attacks must be sent as documents to be detected.
- Spotlighting removed when content is summarised or handed to another agent, which launders the injection ([Route 1](../../advanced/route-1-relay-couloir.md)).
- Treating a scan as a guarantee. Scans reduce the rate; B3, B4 and B7 limit the damage when one gets through.

**Practise it:** [Camp 1](../../camps/camp-1-goal-hijack.md), [Route 1](../../advanced/route-1-relay-couloir.md) ·
**Deep dive:** [ASI01](../risks/asi01-agent-goal-hijack.md), [ASI06](../risks/asi06-memory-context-poisoning.md)

### B6 · Generated code runs only in a sandbox

**What good looks like:** the agent process never calls `eval`, `exec` or a
shell with model output. Code goes to a Container Apps dynamic session (a
Hyper-V isolated sandbox) with egress disabled, one session per user task,
and results come back as data.

```bash
az containerapp sessionpool create -n "$POOL" -g "$RG" -l "$LOCATION" \
  --container-type PythonLTS --max-sessions 100 --cooldown-period 300 \
  --network-status EgressDisabled
```

**Common gaps**

- A "safe" subset of Python enforced with a regex or an AST filter. Sandboxing by parsing has a long history of bypasses.
- Session IDs that are guessable or shared across users, so one user's code can read another's files.
- Egress enabled "for pip install". Bake dependencies into a custom container image instead.

**Practise it:** [Camp 2](../../camps/camp-2-tool-misuse.md) ·
**Deep dive:** [ASI05](../risks/asi05-unexpected-code-execution.md)

### B7 · All model and tool traffic goes through a gateway

**What good looks like:** API Management is the only network path from
agents to models and tools. Public network access is disabled on the model
resources, each agent calls with its own APIM subscription, and the gateway
validates Entra tokens, applies content safety and writes the logs.

```bash
# Model resources are not reachable from the internet (expect: Disabled)
az cognitiveservices account show -n "$AI" -g "$RG" --query properties.publicNetworkAccess
```

**Common gaps**

- A developer key that calls the model endpoint directly "just for testing", left in the deployed config.
- Agent-to-agent calls that bypass the gateway because both agents run in the same cluster.
- Egress from the agent not restricted, so tool results can be sent anywhere (the [Grand Traverse](../../advanced/grand-traverse.md) C5 control).

**Practise it:** [Grand Traverse](../../advanced/grand-traverse.md) ·
**Deep dive:** [ASI07](../risks/asi07-inter-agent-communication.md), [ASI08](../risks/asi08-cascading-failures.md)

### B8 · Token and request budgets per agent

**What good looks like:** every agent has a tokens-per-minute limit, a
request rate limit and a monthly cost budget, keyed to its own identity or
subscription. Hitting a limit alerts a person, and sub-agents inherit the
parent task's remaining budget instead of getting a fresh one.

```xml
<llm-token-limit counter-key="@(context.Subscription.Id)"
                 tokens-per-minute="20000" estimate-prompt-tokens="true" />
<rate-limit-by-key calls="60" renewal-period="60"
                   counter-key="@(context.Subscription.Id)" />
```

**Common gaps**

- Limits keyed by IP address. Every agent in the cluster shares one IP, so one loop throttles them all, or none.
- Per-agent limits that are each reasonable while the fleet as a whole runs away ([Route 5](../../advanced/route-5-avalanche-gully.md)).
- An alert that goes to a shared mailbox nobody reads.

**Practise it:** [Camp 6](../../camps/camp-6-multi-agent.md), [Route 5](../../advanced/route-5-avalanche-gully.md) ·
**Deep dive:** [ASI08](../risks/asi08-cascading-failures.md)

### B9 · Prompts, tool calls and approvals are logged

**What good looks like:** for any session you can answer *who asked, what
the agent read, which tools it called with which arguments, who approved,
and what happened*. LLM and MCP gateway logs, application traces and
approval decisions land in one Log Analytics workspace, with a shared
correlation ID, that the agent identity cannot modify.

```kusto
ApiManagementGatewayLlmLog
| where TimeGenerated > ago(1h)
| take 20
```

**Common gaps**

- Logs that record the tool *name* but not its arguments, so an investigation can't tell a $20 refund from a $2,000 one.
- Blocked attempts not logged. A blocked attack is still an attack in progress ([Watchtower](../../advanced/watchtower.md)).
- Prompt logging switched on without a retention and access decision. Prompts contain personal data; decide who can read them.

**Practise it:** [Watchtower](../../advanced/watchtower.md) ·
**Deep dive:** [ASI10](../risks/asi10-rogue-agents.md)

### B10 · A tested kill switch

**What good looks like:** a script, kept in the repo, that stops one agent
in under five minutes by disabling its identity, removing its role
assignments and suspending its APIM subscription. The on-call engineer has
run it against a test agent in the last 90 days and knows how to undo it.

**Common gaps**

- Disabling the identity only. Tokens already issued stay valid until they expire; suspending the gateway subscription stops them now.
- A kill switch that needs Owner rights the on-call engineer doesn't have at 3 a.m.
- No list of side effects to review afterwards: what did the agent do between the alert and the stop?

**Practise it:** [Camp 7](../../camps/camp-7-trust-rogue.md) ·
**Deep dive:** [ASI10](../risks/asi10-rogue-agents.md), which has the full script

## Rollout order

If you're starting from nothing, adopt the controls in this order. Each
step makes the next one cheaper.

1. **Inventory and identity (B1, B2).** You can't scope, log or stop what you can't name.
2. **Gateway and logs (B7, B9).** One choke point for traffic, and evidence from day one.
3. **Tools and approvals (B3, B4).** Shrink the blast radius before you tune detection.
4. **Content and code (B5, B6).** Reduce how often attacks land.
5. **Budgets and kill switch (B8, B10).** Limit how far a bad day spreads, and practise ending it.

## Recording an exception

When an agent can't meet a control yet, write it down rather than quietly
skipping it. A short record is enough:

```markdown
| Field | Value |
| --- | --- |
| Agent | invoice-triage |
| Control | B4 Human approval for irreversible tools |
| Gap | `mark_paid` runs without approval during the pilot |
| Compensating control | Limited to invoices under 500 EUR in the downstream API; daily review of the audit log |
| Owner | Finance platform lead |
| Review by | 2027-03-31 |
```

!!! tip "Learn it hands-on"
    Base Camp and Camps 1, 2 and 7 of the [Expedition](../../index.md#the-expedition-route)
    exercise B4, B5, B6 and B10 in a local lab.
