# Reference architecture

A secure baseline for agents on Azure. Each numbered control maps to the
risk pages in this guide.

```mermaid
flowchart LR
    U["User / calling app"] -->|"Entra auth"| APP["Agent runtime<br/>Foundry Agent Service, Container Apps or AKS<br/>(Entra Agent ID / managed identity) ①"]
    APP -->|"all model + tool calls"| GW["Azure API Management<br/>AI gateway ②"]
    GW -->|"llm-content-safety ③"| CS["Azure AI Content Safety<br/>Prompt Shields"]
    GW -->|"private endpoint"| M["Foundry model deployments<br/>+ guardrails ④"]
    GW -->|"approved tools only ⑤"| T["MCP servers / APIs<br/>(registered in API Center)"]
    APP -->|"generated code ⑥"| S["Container Apps<br/>dynamic sessions<br/>EgressDisabled"]
    APP -->|"tenant-scoped ⑦"| MEM["Memory / RAG<br/>Cosmos DB, AI Search"]
    APP -->|"managed identity"| KV["Key Vault (RBAC)"]
    APP -. "A2A: Entra tokens ⑧" .-> APP2["Other agents"]
    GW --> LA["Log Analytics<br/>LLM + MCP logs ⑨"]
    APP --> AI["Application Insights<br/>traces"]
    LA --> DEF["Defender for Cloud (AI)<br/>Sentinel ⑩"]
```

| # | Control | Mitigates | Page |
| --- | --- | --- | --- |
| ① | One identity per agent; no keys | ASI03, ASI10 | [ASI03](../risks/asi03-identity-privilege-abuse.md) |
| ② | Single gateway for model and tool traffic | ASI02, ASI07, ASI08 | [ASI02](../risks/asi02-tool-misuse.md) |
| ③ | Prompt Shields on prompts and documents | ASI01, ASI06 | [ASI01](../risks/asi01-agent-goal-hijack.md) |
| ④ | Guardrails at user input, tool call, tool response and output | ASI01, ASI02, ASI06 | [ASI01](../risks/asi01-agent-goal-hijack.md) |
| ⑤ | Tool allowlist from an approved registry, pinned definitions | ASI02, ASI04 | [ASI04](../risks/asi04-supply-chain.md) |
| ⑥ | Hyper-V sandbox, no egress, for generated code | ASI05 | [ASI05](../risks/asi05-unexpected-code-execution.md) |
| ⑦ | Tenant-partitioned memory with provenance | ASI06 | [ASI06](../risks/asi06-memory-context-poisoning.md) |
| ⑧ | Authenticated agent-to-agent calls | ASI07 | [ASI07](../risks/asi07-inter-agent-communication.md) |
| ⑨ | Budgets, breakers and complete logs | ASI08, ASI09 | [ASI08](../risks/asi08-cascading-failures.md) |
| ⑩ | AI threat detection and the kill switch | ASI10 | [ASI10](../risks/asi10-rogue-agents.md) |

## Trust boundaries

Draw these four boundaries on your own architecture. Every arrow that
crosses one needs an identity check on the way in and a log entry.

| Boundary | What crosses it | Treat it as | Enforced by |
| --- | --- | --- | --- |
| **User → agent** | The user's request and identity | Trusted *intent*, untrusted *content* | Entra auth on the app; Prompt Shields user-prompt scan |
| **Outside world → agent context** | Web pages, emails, documents, RAG results, tool output | Untrusted data that may contain instructions | Prompt Shields document scan, spotlighting, taint tracking |
| **Agent → tools and data** | Tool calls and their arguments | An action taken with the agent's authority | Tool allowlist, approvals, OBO tokens, gateway policies |
| **Agent → agent** | Delegated tasks and results | A request from a peer, not from the user | Entra tokens per agent, task envelopes carrying the user and budget |

The second row is the one teams forget. A tool result is *outside* the
trust boundary even when your own API produced it, because the data inside
it came from somebody else.

## Walk through one request

A user asks a support agent to refund an order. This is what each
component does, in order.

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant A as Agent runtime
    participant G as API Management
    participant CS as Content Safety
    participant M as Model
    participant T as Orders MCP server
    participant H as Approver
    U->>A: "Refund order 1042" (Entra token)
    A->>G: Chat request (agent's own APIM subscription)
    G->>CS: Prompt Shields: user prompt
    G->>M: Forward (private endpoint)
    M-->>A: Plan: get_order(1042)
    A->>G: tools/call get_order (OBO token for the user)
    G->>T: Validate token, rate limit, log
    T-->>A: Order data (untrusted content)
    A->>G: Chat request with order data as a document
    G->>CS: Prompt Shields: document attack
    G->>M: Forward
    M-->>A: Plan: issue_refund(1042, 39.00)
    A->>H: Approval card with the real arguments
    H-->>A: Approved (bound to this call)
    A->>G: tools/call issue_refund
    G->>T: Validate, log
    T-->>A: Done
    A-->>U: "Refunded 39.00"
```

What makes this request safe is not any single step. It's that the
injection scans (steps 3 and 10), the tool allowlist checked at the gateway
(7 and 16), the user's own permissions through OBO (6), the approval bound to
the exact call (13–14)
and the gateway logs (all steps) each limit a different failure.

## Component responsibilities

| Component | Must do | Must not do |
| --- | --- | --- |
| Agent runtime | Hold one identity; enforce approvals and taint; pass the user's token on | Store secrets; call models or tools directly; `exec` model output |
| API Management | Authenticate every call; apply budgets and content safety; log LLM and MCP traffic | Use one shared subscription for all agents |
| Content Safety | Scan user prompts and, separately, documents and tool results | Be the only defence against injection |
| Model deployments | Serve requests from the gateway only | Accept API keys or public traffic |
| MCP servers / APIs | Validate arguments and business limits; check the caller's own permissions | Trust that the agent already checked |
| Dynamic sessions | Run generated code with no egress, one session per task | Share sessions across users |
| Memory / RAG | Partition by tenant and user; record provenance; filter by the caller's access | Let recalled text act as a system instruction |
| Key Vault | Hold the few secrets that can't be replaced by managed identity | Be readable vault-wide by every agent |
| Log Analytics / Sentinel | Keep evidence the agent can't alter; raise alerts | Receive logs only from the gateway and miss the runtime's decisions |

## Separate environments

Run development, test and production agents with **different identities,
gateway subscriptions and data**. A test agent with production read
access is a production agent with test-quality controls.

- Development agents use synthetic data and can't reach production APIs or memory stores.
- Red-team exercises (the workshop's attacks, run against your real agent) happen in a test environment that mirrors production controls.
- Promote agent configuration (tool lists, approval rules, prompts) through the same pull-request review and pipeline as code.

## Network posture

- Disable public network access on Foundry, Azure OpenAI, Key Vault, Cosmos DB and AI Search. Reach them through **private endpoints** from the agent's VNet.
- Put API Management in the VNet (or use v2 tiers with VNet integration), so the gateway is the only path to models and tools.
- Control outbound traffic with Azure Firewall or Foundry hosted-agent **network egress controls**. Agents should reach only the hosts their tools need.
- Optional: Azure Firewall Premium's **Prompt Threat Protection** (preview) uses Prompt Shields to inspect AI traffic in the network path.

## Deployment checklist

- [ ] Every component above has diagnostic settings sending to one Log Analytics workspace.
- [ ] The agent identity has no Owner, Contributor or User Access Administrator role anywhere.
- [ ] Model deployments are reachable only through the gateway.
- [ ] Defender for Cloud's AI threat protection plan is enabled on the subscription.
