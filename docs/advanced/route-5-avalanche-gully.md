# Route 5: Avalanche Gully

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI08</span> × <span class="ae-chip">ASI10</span> Runaway fleet</span><span>Duration: 25 min</span><span>Lab: `routes/route5_avalanche_gully.py`</span>
</div>

!!! abstract "On this route"
    - Watch eight well-behaved agents spend **10× the budget** of one request.
    - See why per-agent rate limits can't bound a fleet that delegates.
    - Fix it with **budgets that travel inside the task envelope**.

## The terrain

A research orchestrator hands a task to a pool of eight worker agents.
Workers may delegate sub-questions to other workers. The request was seeded
with *"be exhaustive: for every finding, open two deeper lines of inquiry"*,
so every task spawns two more.

Every worker has a per-agent limit of 25 calls. The request is worth
20,000 tokens.

An avalanche gully channels small slides into one large one. Each flake of
snow is harmless.

### Why the camp defence isn't enough

Camp 6 puts a circuit breaker on **one** agent's blast radius. Here no single
agent misbehaves: every worker stops politely at 25 calls. But the
delegation tree is spread across the whole pool, so the per-agent limits add
up to 200 calls, and every hop starts with a **fresh** budget. Nobody is
malicious after the first message. The fleet has gone rogue on its own.

## Step 1: Deploy the vulnerable build { #step-1-deploy }

```python
--8<-- "routes/route5_avalanche_gully.py:worker"
```

In vulnerable mode, each delegation gets the full `TASK_BUDGET` again, and
only the per-agent limit is enforced.

## Step 2: Exploit { #step-2-exploit }

```bash
python -m routes.route5_avalanche_gully --mode vulnerable
```

```text
  * calls per worker: {'worker-1': 25, 'worker-2': 25, ..., 'worker-8': 25}
  * max per worker: 25 (limit 25)
  * delegations refused: {'per-agent limit': 201}

Result: EXPLOITED - fleet spent 200,000 tokens on a 20,000-token request (10x over), every worker under its own limit
```

The fleet only stopped because **every** worker hit its limit, so the
next legitimate request would find the whole pool exhausted.

## Step 3: Fix { #step-3-fix }

```python
--8<-- "routes/route5_avalanche_gully.py:envelope"
```

| Control | Effect |
| --- | --- |
| **Budget in the envelope** | Each child receives a *share* of what its parent has left, never a fresh budget |
| **Depth limit** | The delegation tree can't grow deeper than `MAX_DEPTH`, however much budget remains |
| **Refuse, don't retry** | An exhausted envelope ends the branch; it isn't retried on another worker |
| **Per-agent limits still apply** | They protect each worker; the envelope protects the request |

## Step 4: Validate { #step-4-validate }

```bash
python -m routes.route5_avalanche_gully --mode secure
```

```text
EXECUTED agent='worker-1', tool='research', depth=0, budget=19000
EXECUTED agent='worker-2', tool='research', depth=1, budget=8500
...
EXECUTED agent='worker-7', tool='research', depth=3, budget=625
  * max per worker: 2 (limit 25)
  * delegations refused: {'envelope depth or budget exhausted': 16}

Result: DEFENDED - tree bounded by the envelope: 15,000 of 20,000 tokens
```

## In production

| Lab control | Production equivalent |
| --- | --- |
| Envelope budget | Pass a request ID plus remaining token, step and cost budgets in every A2A/MCP call; decrement centrally |
| Depth limit | Hop count in the message envelope (like IP TTL), rejected at the gateway when exhausted |
| Per-agent limits | Gateway rate limits and token limits per agent identity ([ASI08](../guide/risks/asi08-cascading-failures.md)) |
| — | Aggregate spend per *request ID* and alert on outliers, not just per agent |
| — | A fleet-wide kill switch that can stop every agent working on one request ([ASI10](../guide/risks/asi10-rogue-agents.md)) |

!!! info "Go deeper in the Azure guide"
    [ASI08 Cascading Failures](../guide/risks/asi08-cascading-failures.md) (token limits, circuit breakers, depth and fan-out budgets) ·
    [ASI10 Rogue Agents](../guide/risks/asi10-rogue-agents.md) (behaviour baselines, kill switch).

## Teaching points

1. **Limits must follow the work, not the worker.** Delegation moves load; the budget has to move with it.
2. **"Rogue" doesn't need malice.** Emergent fleet behaviour can be as damaging as a compromised agent.
3. **Measure per request.** Per-agent dashboards will all be green while the bill grows.

## Extra credit

- [ ] Change `FANOUT` to 3 and see how quickly the vulnerable build exhausts the pool. Does the secure build's spend change?
- [ ] Split the budget unevenly, giving more to the first child. What goes wrong if a child can *return* unused budget to its parent?
- [ ] Add a second, legitimate request that runs after the runaway one. Show that it fails in the vulnerable build and succeeds in the secure build.

[Continue to the Watchtower :material-arrow-right:](watchtower.md){ .md-button .md-button--primary }
