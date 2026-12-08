# ASI08: Cascading Failures

<span class="ae-badge ae-badge--partial">Partial</span><span class="ae-badge ae-badge--id">ASI08:2026</span>

<div class="ae-services" markdown>
**Azure services:** Azure API Management (backend circuit breaker, `llm-token-limit`, `rate-limit-by-key`, load-balanced pools) · Azure Monitor alerts and action groups · Azure Service Bus (dead-letter queues) · Azure Chaos Studio
</div>

!!! abstract "Key takeaways"
    - In a multi-agent system one bad output becomes the **next agent's input**. Errors, poison and cost all compound.
    - Put **circuit breakers, budgets and depth limits** between agents, enforced outside the model.
    - Fail **closed and quiet**: stop, quarantine and alert rather than retry and amplify.

## Real-world scenario

A triage agent mislabels an ordinary alert as "critical breach". The
response agent isolates twenty production hosts. The monitoring agent sees
twenty outages, raises more critical alerts, and the triage agent escalates
again. Within ten minutes the loop has taken down a region and burned the
month's token budget. No single agent did anything outside its permissions.

## Understanding the risk

Cascading failures are what **ASI01 to ASI07 look like at system scale**: a
hijacked goal, a poisoned memory or a spoofed message spreads through
delegation, shared memory and feedback loops. Typical amplifiers:

- **Unbounded loops and recursion:** agents that call each other or themselves with no depth limit.
- **Automatic retries** that turn one malformed request into hundreds.
- **Shared state** that every agent reads and writes, so one write affects all.
- **Implicit trust** in upstream output ("the planner said so").

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| Stop calling a failing backend | APIM backend circuit breaker | GA | Gateway |
| Token budgets per agent or caller | APIM `llm-token-limit` (tokens per minute and quotas) | GA | Gateway |
| Request-rate limits per agent | APIM `rate-limit-by-key` | GA | Gateway |
| Spread and fail over model load | APIM load-balanced backend pools | GA | Gateway |
| Isolate poison messages | Service Bus dead-letter queues, max delivery count | GA | Messaging |
| Alert on spikes and trip automation | Azure Monitor alerts + action groups | GA | Operations |
| Rehearse failures | Azure Chaos Studio | GA | Resilience |
| Depth, fan-out and step budgets | Your orchestrator | Pattern | Application |

!!! info "Why *Partial*"
    Azure limits **traffic and spend** at the gateway. Knowing that an agent
    is in a semantic loop, or that a plan has grown too deep, is orchestrator
    logic you write.

## Implement

### 1. Budgets per agent at the gateway

```xml
<inbound>
  <base />
  <!-- Each agent calls with its own subscription key, so limits apply per agent -->
  <llm-token-limit counter-key="@(context.Subscription.Id)"
                   tokens-per-minute="20000"
                   estimate-prompt-tokens="true"
                   remaining-tokens-variable-name="remainingTokens" />
  <rate-limit-by-key calls="60" renewal-period="60"
                     counter-key="@(context.Subscription.Id)" />
</inbound>
```

### 2. A circuit breaker on each downstream agent or model backend (Bicep)

```bicep
resource executorBackend 'Microsoft.ApiManagement/service/backends@2024-05-01' = {
  parent: apim
  name: 'executor-agent'
  properties: {
    url: 'https://executor.internal.contoso.com'
    protocol: 'http'
    circuitBreaker: {
      rules: [
        {
          name: 'trip-on-errors'
          failureCondition: {
            count: 5
            interval: 'PT1M'
            statusCodeRanges: [ { min: 500, max: 599 } ]
          }
          tripDuration: 'PT2M'
          acceptRetryAfter: true
        }
      ]
    }
  }
}
```

### 3. Depth, fan-out and step budgets in the orchestrator

```python
from dataclasses import dataclass

@dataclass(frozen=True)
class Budget:
    max_depth: int = 3        # orchestrator -> sub-agent -> sub-sub-agent
    max_fanout: int = 5       # parallel delegations per step
    max_steps: int = 25       # tool calls per task
    max_irreversible: int = 1 # e.g. isolate host, send payment

class BudgetExceeded(Exception): ...

def delegate(task, depth: int, budget: Budget, spent: dict):
    if depth >= budget.max_depth:
        raise BudgetExceeded("delegation too deep")
    if len(task.subtasks) > budget.max_fanout:
        raise BudgetExceeded("fan-out too wide")
    spent["steps"] += 1
    if spent["steps"] > budget.max_steps:
        raise BudgetExceeded("step budget exhausted")
    # Pass the remaining budget down - children never get a fresh one.
    return [run_agent(sub, depth + 1, budget, spent) for sub in task.subtasks]
```

On `BudgetExceeded`, **stop and escalate to a human** rather than retrying.

### 4. Don't let messages loop forever

Set a low **max delivery count** on agent queues so poison messages move to
the dead-letter queue after a few attempts, and alert on dead-letter growth.

## Detect and respond

Token spikes per agent: join the LLM log to the gateway log on
`CorrelationId` to get the APIM subscription (one per agent):

```kusto
ApiManagementGatewayLlmLog
| where TimeGenerated > ago(1h)
| join kind=inner (
    ApiManagementGatewayLogs
    | where TimeGenerated > ago(1h)
    | project CorrelationId, ApimSubscriptionId
  ) on CorrelationId
| summarize tokens = sum(TotalTokens) by ApimSubscriptionId, bin(TimeGenerated, 5m)
| where tokens > 50000
```

Throttling and 5xx bursts across agent APIs (a sign the breaker is working,
or should be):

```kusto
ApiManagementGatewayLogs
| where TimeGenerated > ago(1h)
| where ResponseCode == 429 or ResponseCode >= 500
| summarize count() by ApiId, ResponseCode, bin(TimeGenerated, 5m)
| where count_ > 20
```

!!! note "Enable LLM logging first"
    `ApiManagementGatewayLlmLog` is populated only when LLM logging is enabled
    in the API Management diagnostic settings (resource-specific mode). Tune
    the thresholds to your own baseline before saving an alert rule.

**Response:** wire the alert to an action group that runs automation to
**suspend the agents' APIM subscriptions** (your kill switch, see ASI10),
drain the queues to the dead-letter queue, and resume one agent at a time.

## Review checklist

- [ ] **ASI08-C1** Every agent has its own token and request budget at the gateway.
- [ ] **ASI08-C2** Each downstream agent or model backend has a circuit breaker.
- [ ] **ASI08-C3** Orchestrators enforce depth, fan-out and step budgets, and pass remaining budget down.
- [ ] **ASI08-C4** Queues have a max delivery count and monitored dead-letter queues.
- [ ] **ASI08-C5** Alerts on token, error and throttle spikes trigger automated containment.
- [ ] **ASI08-C6** Failure modes (bad output, slow agent, loop) are rehearsed with Chaos Studio or game days.

## Try it hands-on

[:material-hiking: Camp 6 · Whispering Col](../../camps/camp-6-multi-agent.md): watch one spoofed message cascade through a planner and executor, then contain it.

**Advanced:** [:material-carabiner: Route 5 · Avalanche Gully](../../advanced/route-5-avalanche-gully.md): a delegating fleet that per-agent limits can't bound.

## See also

- Related: [ASI06 Memory Poisoning](asi06-memory-context-poisoning.md) · [ASI07 Inter-Agent Communication](asi07-inter-agent-communication.md) · [ASI10 Rogue Agents](asi10-rogue-agents.md)
- Crosswalk: LLM10:2025 Unbounded Consumption
- Microsoft Learn: [Backends and circuit breakers in API Management](https://learn.microsoft.com/azure/api-management/backends) · [Limit LLM token usage](https://learn.microsoft.com/azure/api-management/llm-token-limit-policy)
