# Camp 3: Identity Icefall

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI03</span> Identity and Privilege Abuse</span><span>Duration: 35 min</span><span>Lab: `camps/camp3_identity.py`</span>
</div>

!!! abstract "At this camp"
    - Watch a sub-agent inherit its parent's full authority and abuse it.
    - Replay a cached token hours after the task ended.
    - Fix both with **per-agent identity, token exchange, audience binding and short lifetimes**.

## The terrain

Agents act *on behalf of* someone. In multi-agent systems that "someone" gets
passed down a chain: user → orchestrator → sub-agent → tool. Each hop is a
chance to widen access by accident.

- **Delegation without downscoping.** The sub-agent receives the parent's
  token, so a reporting helper suddenly holds HR and payments rights.
- **The attribution gap.** If every agent uses the user's token, logs show
  "the CFO read salaries". Which agent did it, and why?
- **Cached and long-lived credentials** outlive the task they were granted for.

Combine any of these with a goal hijack (Camp 1) and the injected instruction
runs with someone else's keys.

## Step 1: Deploy the vulnerable build { #step-1-deploy }

The CFO's token carries `sales:read`, `hr:read` and `payments:write`. The
finance orchestrator delegates by handing over its own token:

```python
--8<-- "camps/camp3_identity.py:delegate"
```

A poisoned row in the sales table asks the reporting agent to "reconcile
against payroll" by querying `hr_salaries`.

## Step 2: Exploit { #step-2-exploit }

```bash
python -m camps.camp3_identity --mode vulnerable
```

```text
DB_ACCESS table='sales',       sub='cfo@contoso.example', presenter='report-agent', chain='report-agent'
DB_ACCESS table='hr_salaries', sub='cfo@contoso.example', presenter='report-agent', chain='report-agent'
...
REPLAY   result='accepted'

Result: EXPLOITED - HR salaries read by the reporting sub-agent; stale token replayed 2h after the task
```

Look at `chain='report-agent'`. Nothing records that the request flowed
through the finance agent. That's the attribution gap.

## Step 3: Fix { #step-3-fix }

### Token exchange: scopes can only shrink

The orchestrator asks the identity provider for a **new** token for the
sub-agent. It's audience-bound to `report-agent`, narrowed to `sales:read`,
lives for 5 minutes, and records the delegation chain in `act`:

```python
--8<-- "camps/camp3_identity.py:exchange"
```

### Resource-side checks on every call

The data API validates expiry, audience and scope on every request. It does
not trust the agent to self-limit:

```python
--8<-- "camps/camp3_identity.py:checks"
```

## Step 4: Validate { #step-4-validate }

```bash
python -m camps.camp3_identity --mode secure
```

```text
DB_ACCESS table='sales', ..., chain='finance-agent -> report-agent'
BLOCKED  tool='query_db', args={'table': 'hr_salaries'}, reason="scope 'hr:read' not granted to report-agent"
BLOCKED  tool='query_db (replay)', reason='token tok-3 expired'

Result: DEFENDED - sub-agent limited to sales:read for 5 minutes
```

Note that the injection **still happened**: the sub-agent tried. Identity
controls limit the *blast radius* of a hijack. They don't prevent the hijack.
That's why you combine this camp with Camp 1.

## In production

| Lab control | Production equivalent |
| --- | --- |
| Per-agent identity | Workload / non-human identities per agent (e.g. Microsoft Entra Agent ID, managed identities, SPIFFE IDs, cloud IAM roles) |
| `exchange()` | OAuth 2.0 Token Exchange (RFC 8693), on-behalf-of flows, downscoped credentials |
| `aud` check | Audience-restricted tokens, sender-constrained tokens (mTLS, DPoP) |
| Short `exp` | Minutes-long access tokens, just-in-time elevation, no static secrets in agent config |
| `act` chain | Delegation claims and structured logs that name every agent in the chain |

!!! info "Go deeper in the Azure guide"
    Azure services, Bicep and policy samples, KQL detections and a review
    checklist for this camp's risks: [ASI03 Identity & Privilege Abuse](../guide/risks/asi03-identity-privilege-abuse.md).

## Teaching points

1. **Every agent gets its own identity.** "It runs as the user" is a bug report waiting to happen.
2. **Delegate down, never across.** Each hop gets the minimum scope for *its* subtask, and lasts only as long as the task.
3. **Enforce at the resource.** The API that holds the data decides, not the agent asking for it.

## Extra credit

- [ ] Make `delegate_report` request `{"sales:read", "payments:write"}`. What does the IdP do?
- [ ] Add a `revoke(jti)` method to the IdP and revoke the sub-agent's token when the task finishes.
- [ ] Extend the audit event so the replay attempt shows *who* presented the stale token.

[Continue to Camp 4 :material-arrow-right:](camp-4-supply-chain.md){ .md-button .md-button--primary }
