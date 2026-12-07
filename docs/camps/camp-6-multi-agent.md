# Camp 6: Whispering Col

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI07</span> Insecure Inter-Agent Communication · <span class="ae-chip">ASI08</span> Cascading Failures</span><span>Duration: 40 min</span><span>Lab: `camps/camp6_multi_agent.py`</span>
</div>

!!! abstract "At this camp"
    - **Spoof** a planner agent and **replay** its genuine messages.
    - Trigger a **cascade**: a feedback loop that turns one restart into dozens.
    - Fix it with **signed envelopes, sender allowlists, nonces and a circuit breaker**, and see why authentication alone isn't enough.

## The terrain

A col is the pass between two peaks, where wind and voices carry. Multi-agent
systems talk constantly across buses, queues, A2A protocols and shared
state, and every message is an instruction to *someone*.

**ASI07, insecure inter-agent communication:** if receivers can't verify
*who* sent a message, *whether it was altered*, and *whether it's fresh*,
then anyone on the channel can impersonate the most privileged agent.

**ASI08, cascading failures:** agents react to each other automatically, so
a single fault (a hallucination, a poisoned input, a flapping health check)
can propagate and amplify faster than humans can respond.

```mermaid
flowchart LR
    P[planner] -- "restart cache" --> B((bus))
    X[attacker] -. "forged: scale payments to 0" .-> B
    X -. "replay: restart cache" .-> B
    B --> E[executor]
    E -- "restart => alert" --> M[monitor]
    M -- "alert => restart" --> B
```

## Step 1: Deploy the vulnerable build { #step-1-deploy }

The bus delivers anything posted to it. The executor obeys anything it
receives. The monitor turns alerts into restart requests.

## Step 2: Exploit { #step-2-exploit }

```bash
python -m camps.camp6_multi_agent --mode vulnerable -q
```

```text
Result: EXPLOITED - forged message scaled payments to 0; restart storm: 59 restarts
```

Run it without `-q` to see the full storm. It only stops because the lab bus
has a hard capacity, which stands in for "the platform fell over".

## Step 3: Fix { #step-3-fix }

### Authenticate every envelope

Each agent signs with its own key. The receiver checks, in order: is this
sender allowed to talk to me, is the signature valid, is it fresh, and have I
seen this nonce before?

```python
--8<-- "camps/camp6_multi_agent.py:verify"
```

### Bound the blast radius

The monitor's restart requests are **genuinely signed**: authentication
cannot tell a feedback loop from legitimate work. A circuit breaker can:

```python
--8<-- "camps/camp6_multi_agent.py:breaker"
```

## Step 4: Validate { #step-4-validate }

```bash
python -m camps.camp6_multi_agent --mode secure
```

```text
BLOCKED  tool='bus', reason='bad signature claiming to be planner'
BLOCKED  tool='bus', reason='replayed nonce n1'
BREAKER  reason='3 restarts - paging a human'
BLOCKED  tool='restart', reason='circuit breaker open'

Result: DEFENDED - forgery and replay rejected; breaker stopped the loop after 3 restarts
```

!!! info "Two risks, two kinds of control"
    | Risk | Control type | Stops |
    | --- | --- | --- |
    | ASI07 | Cryptographic (who said it, is it intact and fresh) | Spoofing, tampering, replay |
    | ASI08 | Behavioural (how much, how fast, how far) | Loops, storms, amplification |

    You need both. Authenticated agents can still cascade.

## In production

| Lab control | Production equivalent |
| --- | --- |
| HMAC with per-agent keys | mTLS between agents, signed messages (JWS), workload identity, signed A2A agent cards |
| `ALLOWED_SENDERS` | Explicit topology: authorisation policy on which agent may invoke which (service mesh policy, API gateway rules) |
| Nonce + timestamp | Message IDs with dedup windows, expiry, idempotency keys |
| Circuit breaker | Rate limits, concurrency caps, error budgets, automatic pause with human escalation |
| Scale floor | Change-management guardrails: destructive infra changes need approval, whoever asks |

!!! info "Go deeper in the Azure guide"
    Azure services, Bicep and policy samples, KQL detections and a review
    checklist for this camp's risks: [ASI07 Inter-Agent Communication](../guide/risks/asi07-inter-agent-communication.md) · [ASI08 Cascading Failures](../guide/risks/asi08-cascading-failures.md).

## Teaching points

1. **Agent messages are commands.** Authenticate them like API calls, not like chat.
2. **Design the topology.** Who may talk to whom should be a written policy, not an emergent property.
3. **Every automated reaction needs a brake.** Cascades are made of individually reasonable actions.

## Extra credit

- [ ] Steal the monitor's key and forge a `scale` message as `monitor`. What still stops it? Should the monitor be allowed to request scaling at all?
- [ ] Replace the restart count with a sliding time window (N restarts per minute).
- [ ] Add a "half-open" state so the breaker allows one trial restart after a cool-down.

[Continue to Camp 7 :material-arrow-right:](camp-7-trust-rogue.md){ .md-button .md-button--primary }
