---
hide:
  - toc
---

# Azure Services Matrix

Which Azure services help with which risks. **●** means a primary control,
**○** means a supporting control. Status labels and preview features change
often, so check each service's Microsoft Learn page before you commit to a design.

<div class="ae-matrix" markdown>

| Service | 01 | 02 | 03 | 04 | 05 | 06 | 07 | 08 | 09 | 10 |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| **Prompt Shields** (Content Safety) | ● | ○ |  | ○ |  | ● | ○ |  | ○ |  |
| **Foundry guardrails** (intervention points) | ● | ● |  | ○ | ○ | ● |  |  | ○ |  |
| **Task Adherence** (preview) | ○ | ● |  |  |  |  |  |  | ● | ○ |
| **Foundry MCP tool** (`allowed_tools`, `require_approval`) | ○ | ● |  | ○ |  |  |  |  | ● |  |
| **Azure API Management** (AI gateway) | ● | ● | ○ | ● |  |  | ● | ● |  | ● |
| **Azure API Center** |  |  |  | ● |  |  |  |  |  | ○ |
| **Microsoft Entra Agent ID** |  | ○ | ● |  |  |  | ● |  |  | ● |
| **Managed identities / OBO** |  | ○ | ● |  | ○ |  | ● |  |  |  |
| **Conditional Access + ID Protection for agents** |  |  | ● |  |  |  | ○ |  |  | ● |
| **Azure Key Vault** (RBAC) |  |  | ● | ○ | ○ |  | ○ |  |  |  |
| **Container Apps dynamic sessions / Sandboxes** |  | ○ |  |  | ● |  |  |  |  |  |
| **Azure Container Registry + Defender for Containers** |  |  |  | ● | ○ |  |  |  |  |  |
| **Azure Cosmos DB** (partitioning, RBAC, PITR) |  |  |  |  |  | ● |  | ○ |  |  |
| **Azure AI Search** (security trimming) |  |  | ○ |  |  | ● |  |  |  |  |
| **Azure Service Bus** (Entra auth, DLQ, dedup) |  |  |  |  |  |  | ● | ● |  |  |
| **Defender for Cloud** (AI threat protection) | ● | ● | ○ | ● | ○ | ○ |  |  |  | ● |
| **Microsoft Sentinel** | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ● |
| **Azure Monitor / Application Insights** | ○ | ○ | ○ | ○ | ○ | ○ | ○ | ● | ● | ● |
| **Azure Policy** |  |  | ○ | ○ | ○ |  |  |  |  | ● |
| **Microsoft Purview** |  |  |  |  |  | ○ |  |  | ○ | ○ |
| **Azure Chaos Studio** |  |  |  |  |  |  |  | ● |  | ○ |

</div>

Column key: [01](risks/asi01-agent-goal-hijack.md) ·
[02](risks/asi02-tool-misuse.md) ·
[03](risks/asi03-identity-privilege-abuse.md) ·
[04](risks/asi04-supply-chain.md) ·
[05](risks/asi05-unexpected-code-execution.md) ·
[06](risks/asi06-memory-context-poisoning.md) ·
[07](risks/asi07-inter-agent-communication.md) ·
[08](risks/asi08-cascading-failures.md) ·
[09](risks/asi09-human-agent-trust.md) ·
[10](risks/asi10-rogue-agents.md)

## Log tables used in this guide

| Table | Populated by | Used in |
| --- | --- | --- |
| `SecurityAlert` | Defender for Cloud (incl. AI threat protection) | ASI01, 02, 04, 05, 06, 10 |
| `ApiManagementGatewayLogs` | APIM diagnostic settings (resource-specific) | ASI01, 07, 08, 10 |
| `ApiManagementGatewayLlmLog` | APIM LLM logging | ASI08 |
| `ApiManagementGatewayMCPLog` | APIM MCP server logging | ASI02, 04 |
| `AADServicePrincipalSignInLogs` | Entra diagnostic settings | ASI03, 07 |
| `AzureDiagnostics` (Key Vault) | Key Vault diagnostic settings | ASI03 |
| `ContainerAppSystemLogs` / `_CL` | Container Apps environment logging | ASI05 |
| `AppDependencies` | Application Insights (OpenTelemetry) | ASI09 |
