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

!!! tip "Learn it hands-on"
    Base Camp and Camps 1, 2 and 7 of the [Expedition](../../index.md#the-expedition-route)
    exercise B4, B5, B6 and B10 in a local lab.
