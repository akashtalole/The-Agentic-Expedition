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
