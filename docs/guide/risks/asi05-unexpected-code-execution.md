# ASI05: Unexpected Code Execution (RCE)

<span class="ae-badge ae-badge--full">Full</span><span class="ae-badge ae-badge--id">ASI05:2026</span>

<div class="ae-services" markdown>
**Azure services:** Azure Container Apps dynamic sessions · Container Apps Sandboxes · Foundry Code Interpreter · Defender for Containers / Servers · Azure Policy
</div>

!!! abstract "Key takeaways"
    - Model output is **attacker-influenced text**. Never pass it to `eval`, `exec`, a shell or a deserialiser in a process that holds secrets or network access.
    - Run generated code in a **Hyper-V-isolated sandbox with egress disabled**, one session per user or task.
    - Separate *generating* code from *running* it, and gate elevated runs behind approval.

## Real-world scenario

A data-analysis agent answers questions by writing Python and executing it
in its own App Service container "for speed". A crafted CSV includes an
instruction that leads the model to emit
`__import__('os').environ` and post the result to a webhook. The container
holds the app's managed identity, so the attacker now has a token.

OWASP's examples include a vibe-coding agent deleting production data, shell
injection through tool arguments, unsafe `eval()` in an agent's memory
system, and a package install that yields a reverse shell.

## Understanding the risk

Agents turn text into actions, and the shortest path from text to
compromise is **code execution**: code interpreters, shell tools,
template engines, `pickle`, dynamic imports, and "install whatever package
the model suggests". The danger depends on **where** the code runs and
**what it can reach**.

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| Hyper-V isolated sessions for untrusted code | Container Apps dynamic sessions (code interpreter / custom container) | GA | Execution |
| Outbound network blocked | Session pool `sessionNetworkConfiguration.status: EgressDisabled` | GA | Execution |
| Short-lived, auto-destroyed sessions | Session pool cooldown | GA | Execution |
| Stateful sandboxes with egress policies | Container Apps Sandboxes | See Learn | Execution |
| Managed sandbox for Foundry agents | Foundry Code Interpreter (on dynamic sessions; no outbound network) | GA | Execution |
| Least-privilege access to the pool | `Azure ContainerApps Session Executor` role | GA | Identity |
| Runtime threat detection | Defender for Containers / Servers | GA | Operations |

## Implement

### 1. A locked-down session pool (Bicep)

```bicep
param location string = resourceGroup().location
param agentPrincipalId string
@description('Role definition GUID of "Azure ContainerApps Session Executor" (look it up, see below)')
param sessionExecutorRoleId string

resource pool 'Microsoft.App/sessionPools@2026-07-01' = {
  name: 'sp-agent-code'
  location: location
  properties: {
    poolManagementType: 'Dynamic'
    containerType: 'PythonLTS'
    sessionNetworkConfiguration: {
      status: 'EgressDisabled'          // generated code cannot call out
    }
    dynamicPoolConfiguration: {
      lifecycleConfiguration: {
        cooldownPeriodInSeconds: 300    // idle sessions are destroyed
      }
    }
    scaleConfiguration: {
      maxConcurrentSessions: 20
      readySessionInstances: 2
    }
  }
}

// Only the agent's identity may execute code in the pool.
resource executor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(pool.id, agentPrincipalId, 'session-executor')
  scope: pool
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions',
      sessionExecutorRoleId)
    principalId: agentPrincipalId
    principalType: 'ServicePrincipal'
  }
}
```

Look up the built-in role's ID and pass it in at deploy time:

```bash
az role definition list --name "Azure ContainerApps Session Executor" --query "[0].name" -o tsv
```

Callers to the pool management API need an Entra token with the audience
`https://dynamicsessions.io`.

### 2. One session per user or task

Use a session identifier that is unguessable and scoped to one user's task,
and never reuse it across users or trust boundaries. In Foundry Code
Interpreter, containers aren't isolated per agent or per user inside a
project, so treat **container IDs as sensitive**.

```python
import secrets

def session_id_for(user_oid: str, task_id: str) -> str:
    # Opaque, per user+task; stored server-side, never shown to the model or client.
    return f"{task_id}-{secrets.token_urlsafe(16)}"
```

### 3. Ban in-process evaluation

```python
# ❌ Never: eval(model_output), exec(...), subprocess.run(model_output, shell=True),
#           pickle.loads(untrusted), yaml.load(untrusted)  (use yaml.safe_load)
# ✅ Instead: send code to the sandbox; parse data with safe parsers;
#           implement maths with an AST allowlist (see Camp 2's safe_eval).
```

Enforce the rule in CI with a linter, e.g. Bandit's `B307` (eval), `B602`
(shell=True) and `B301` (pickle).

## Detect and respond

Container Apps system logs for the environment hosting the pool:

```kusto
ContainerAppSystemLogs_CL
| where TimeGenerated > ago(1d)
| where Log_s has_any ("session", "sandbox")
| take 100
```

Defender alerts on the hosts that run agent code:

```kusto
let agentScopes = dynamic(["/resourceGroups/rg-agents/"]);  // your agent resource groups
SecurityAlert
| where TimeGenerated > ago(7d)
| where AlertSeverity in ("High", "Medium")
| where ResourceId has_any (agentScopes)
| project TimeGenerated, AlertName, AlertSeverity, CompromisedEntity, ResourceId, Description
```

!!! note "Table names vary"
    The Container Apps log table depends on your logging configuration
    (`ContainerAppSystemLogs_CL` for legacy custom tables, or
    `ContainerAppSystemLogs` for resource-specific tables). Adjust the query
    to match your workspace.

**Response:** delete the session pool's active sessions, rotate anything
the executing identity could reach, and search for the prompt or document
that produced the code.

## Review checklist

- [ ] **ASI05-C1** No `eval`, `exec`, `shell=True`, unsafe deserialisation or dynamic import of model output in agent code (CI enforced).
- [ ] **ASI05-C2** Generated code runs only in dynamic sessions or Sandboxes with **egress disabled** unless justified.
- [ ] **ASI05-C3** Sessions are per user and task, auto-expire, and are never shared across trust boundaries.
- [ ] **ASI05-C4** The sandbox has no managed identity or secrets it doesn't strictly need.
- [ ] **ASI05-C5** Package installs by agents are disabled, or limited to a pinned allowlist mirror.
- [ ] **ASI05-C6** Elevated or production-touching executions need human approval.

## Try it hands-on

[:material-hiking: Camp 2 · Toolsmith's Ridge](../../camps/camp-2-tool-misuse.md): turn an `eval()` calculator into RCE, then replace it with an AST allowlist.

## See also

- Related: [ASI02 Tool Misuse](asi02-tool-misuse.md) · [ASI03 Identity](asi03-identity-privilege-abuse.md)
- Crosswalk: LLM05:2025 Improper Output Handling · LLM06:2025 Excessive Agency
- Microsoft Learn: [Dynamic sessions](https://learn.microsoft.com/azure/container-apps/sessions) · [Code interpreter sessions](https://learn.microsoft.com/azure/container-apps/sessions-code-interpreter) · [Sandboxes overview](https://learn.microsoft.com/azure/container-apps/sandboxes-overview)
