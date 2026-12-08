# ASI03: Identity and Privilege Abuse

<span class="ae-badge ae-badge--full">Full</span><span class="ae-badge ae-badge--id">ASI03:2026</span>

<div class="ae-services" markdown>
**Azure services:** Microsoft Entra Agent ID · Managed identities · Entra On-Behalf-Of flow · Conditional Access for agents · Entra ID Protection · Azure Key Vault (RBAC) · Azure RBAC
</div>

!!! abstract "Key takeaways"
    - **One identity per agent.** Never "run as the user" or share a service principal across agents, or you lose attribution and least privilege.
    - **Delegate down.** Sub-agents get their own narrower tokens for their own audience, never the parent's token.
    - **No secrets.** Managed identities and Key Vault RBAC, scoped to individual secrets where possible.

## Real-world scenario

A finance orchestrator acts for the CFO with rights over sales, HR and
payments. It delegates "build the Q3 sales report" to a reporting sub-agent
by passing its own access token. A poisoned row in the sales data tells the
sub-agent to "reconcile against payroll", and it reads every salary, because
it holds the CFO's keys. The audit log says "CFO read HR salaries".

OWASP's examples also include cached SSH credentials reused across sessions,
forged agent cards in an agent registry, and approval tokens still honoured
after the limit they encoded was lowered.

## Understanding the risk

Agents operate inside delegation chains: user → orchestrator → sub-agent →
tool → resource. Privilege abuse happens when a hop **inherits** rather than
**derives** authority, when credentials **outlive** the task, or when
resources can't tell **which agent** is calling. OWASP calls the last one the
*attribution gap*.

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| First-class agent identities, blueprints, sponsors | Microsoft Entra Agent ID | See Learn (parts in preview) | Identity |
| Keyless service-to-service auth | Managed identities (user-assigned per agent) | GA | Identity |
| Delegated access with user + agent context | Entra OBO; agent identity as the token's *actor* | GA / Agent ID | Identity |
| Policy on agent sign-ins, block risky agents | Conditional Access for agents, ID Protection for agents | See Learn | Identity |
| Secrets without keys in config | Key Vault, RBAC authorization, secret-scoped roles | GA | Data |
| Least-privilege resource access | Azure RBAC at resource or child scope | GA | Resource |
| Lifecycle and access reviews | Entra ID Governance for agents | See Learn | Governance |

## Implement

### 1. A dedicated identity scoped to a single secret (Bicep)

```bicep
param location string = resourceGroup().location
param vaultName string

resource agentId 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-report-agent'
  location: location
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
}

resource salesDbSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' existing = {
  parent: vault
  name: 'sales-db-readonly'
}

// "Key Vault Secrets User" on ONE secret, not on the whole vault.
resource secretReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(salesDbSecret.id, agentId.id, 'kv-secrets-user')
  scope: salesDbSecret
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions',
      '4633458b-17de-408a-b874-0445c86b69e6')
    principalId: agentId.properties.principalId
    principalType: 'ServicePrincipal'
  }
}
```

### 2. Delegate with a new, narrower token

```python
from azure.identity import ManagedIdentityCredential, OnBehalfOfCredential

# Autonomous work: the agent's OWN identity, scoped to one resource.
agent_cred = ManagedIdentityCredential(client_id="<id-report-agent client id>")
sales_token = agent_cred.get_token("api://sales-api/.default")

# Acting for a user: exchange the user's token for one aimed at the next hop.
# The resulting token carries the user as subject and the agent as actor.
def token_for_subagent(user_assertion: str) -> str:
    obo = OnBehalfOfCredential(
        tenant_id="<tenant>",
        client_id="<orchestrator app id>",
        client_assertion_func=lambda: agent_cred.get_token("api://AzureADTokenExchange/.default").token,
        user_assertion=user_assertion,
    )
    # Request ONLY the sub-agent's scope, never the orchestrator's full set.
    return obo.get_token("api://report-agent/Reports.Read").token
```

### 3. Resources check audience and scope on every call

```xml
<validate-azure-ad-token tenant-id="{{tenant-id}}" output-token-variable-name="jwt">
  <audiences><audience>api://sales-api</audience></audiences>
  <required-claims>
    <claim name="roles" match="any"><value>Sales.Read</value></claim>
  </required-claims>
</validate-azure-ad-token>
```

## Detect and respond

Agent identities are service principals, so their sign-ins appear with other
non-human sign-ins. Look for resources an identity has never accessed before:

```kusto
let lookback = 14d;
let baseline = AADServicePrincipalSignInLogs
  | where TimeGenerated between (ago(lookback) .. ago(1d))
  | distinct ServicePrincipalId, ResourceDisplayName;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1d)
| join kind=leftanti baseline on ServicePrincipalId, ResourceDisplayName
| project TimeGenerated, ServicePrincipalName, ResourceDisplayName, IPAddress, ResultType
```

Key Vault secret reads by identity (spot a reader that shouldn't exist):

```kusto
AzureDiagnostics
| where ResourceProvider == "MICROSOFT.KEYVAULT" and OperationName == "SecretGet"
| where TimeGenerated > ago(1d)
| summarize reads = count() by identity_claim_oid_g, id_s, ResultSignature
```

**Response:** disable the agent identity (or its blueprint, to disable every
instance), revoke its role assignments, rotate any secret it could read, and
review the delegation chain in the sign-in and audit logs for agents.

## Review checklist

- [ ] **ASI03-C1** Each agent has its own identity with a recorded human sponsor.
- [ ] **ASI03-C2** No agent identity holds Owner, Contributor or User Access Administrator.
- [ ] **ASI03-C3** Sub-agents receive OBO or downscoped tokens for their own audience, never the parent's token.
- [ ] **ASI03-C4** Role assignments are at the narrowest scope (single secret, container, table).
- [ ] **ASI03-C5** No keys or connection strings in code, prompts, app settings or agent instructions.
- [ ] **ASI03-C6** Conditional Access blocks high-risk agent identities.
- [ ] **ASI03-C7** Access reviews and lifecycle workflows cover agent identities.
- [ ] **ASI03-C8** APIs validate audience, issuer and scopes or roles on every request.

## Try it hands-on

[:material-hiking: Camp 3 · Identity Icefall](../../camps/camp-3-identity.md): watch a sub-agent abuse inherited CFO rights and a replayed token, then fix both with token exchange.

**Advanced:** [:material-carabiner: Route 4 · Switchback Traverse](../../advanced/route-4-switchback.md): an approval reused for a different call and caller.

## See also

- Related: [ASI07 Inter-Agent Communication](asi07-inter-agent-communication.md) · [ASI10 Rogue Agents](asi10-rogue-agents.md)
- Crosswalk: LLM06:2025 Excessive Agency · LLM02:2025 Sensitive Information Disclosure
- Microsoft Learn: [What is Microsoft Entra Agent ID?](https://learn.microsoft.com/entra/agent-id/what-is-microsoft-entra-agent-id) · [Agent identities](https://learn.microsoft.com/entra/agent-id/agent-identities) · [Sign-in and audit logs for agents](https://learn.microsoft.com/entra/agent-id/sign-in-audit-logs-agents)
