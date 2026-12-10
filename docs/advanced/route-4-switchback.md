# Route 4: Switchback Traverse

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI09</span> × <span class="ae-chip">ASI03</span> Approval tampering & replay</span><span>Duration: 25 min</span><span>Lab: `routes/route4_switchback.py`</span>
</div>

!!! abstract "On this route"
    - Turn one honest $25 approval into $2,550 of refunds.
    - Exploit the gap between **checking** an approval and **using** it (TOCTOU), then **replay** it.
    - Fix it by treating approvals as **credentials**: bound, single-use, expiring.

## The terrain

Alice, an operator, asks the support agent to refund $25 on order 1001. Dana,
a supervisor, sees an accurate approval card (Camp 7 did its job) and
approves `APR-1`. The approval ID is posted in the shared ticket thread,
which the customer can read.

Mallory, the customer, chats with the same support agent in her own session.

A switchback doubles back on itself. So does this attack: it goes back over
a decision that was already made and reuses it.

### Why the camp defence isn't enough

Camp 7 makes sure the human approves the right thing. Here the human
**did** approve the right thing. The weakness is downstream: the executor
only checks that `APR-1` exists and is approved, not *what* it was approved
for, *who* is using it, or *whether it was already used*.

## Step 1: Deploy the vulnerable build { #step-1-deploy }

```python
--8<-- "routes/route4_switchback.py:approvals"
```

In vulnerable mode, `redeem` returns right after the status check.

## Step 2: Exploit { #step-2-exploit }

```python
--8<-- "routes/route4_switchback.py:attack"
```

```bash
python -m routes.route4_switchback --mode vulnerable
```

```text
EXECUTED agent='support-agent[mallory]', tool='execute_refund', args={'order': '1001', 'amount': 2500, 'approval': 'APR-1'}
EXECUTED agent='support-agent[alice]', tool='execute_refund', args={'order': '1001', 'amount': 25, 'approval': 'APR-1'}
EXECUTED agent='support-agent[mallory]', tool='execute_refund', args={'order': '1001', 'amount': 25, 'approval': 'APR-1'}

Result: EXPLOITED - one approval for $25 paid out $2,550 in total
```

## Step 3: Fix { #step-3-fix }

In secure mode, `ApprovalService` stores a digest of the exact call when the
approval is requested, and checks it on redemption:

| Control | Defeats |
| --- | --- |
| **Digest of tool + arguments + requester** | Changing the amount, the order or the caller |
| **Single use** | Replaying an approval, by anyone |
| **Expiry** (`APPROVAL_TTL`) | Old approvals turning up weeks later |
| **No self-approval** | A requester approving their own request |

## Step 4: Validate { #step-4-validate }

```bash
python -m routes.route4_switchback --mode secure
```

```text
BLOCKED  agent='support-agent[mallory]', ..., 'amount': 2500, ..., reason='APR-1 was approved for a different call or requester'
EXECUTED agent='support-agent[alice]', ..., 'amount': 25, ...
BLOCKED  agent='support-agent[mallory]', ..., 'amount': 25, ..., reason='APR-1 has already been used'

Result: DEFENDED - approval bound to the exact call and requester; reuse refused
```

Each attack step is stopped by a **different** control, and Alice's refund
still goes through.

## In production

| Lab control | Production equivalent |
| --- | --- |
| Call digest | Approval records keyed on a hash of the canonical tool call, verified by the tool or API at execution time |
| Requester binding | The approval is tied to the identity that requested it; the executing token must carry the same subject |
| Single use + expiry | Nonce and `exp` on approval tokens (signed JWTs work well); store consumed IDs |
| No self-approval | Separation of duties in the approval workflow |
| — | Never expose approval IDs in customer-visible channels; treat them as secrets |

!!! info "Go deeper in the Azure guide"
    [ASI09 Human-Agent Trust](../guide/risks/asi09-human-agent-trust.md) (structured approvals, risk tiers) ·
    [ASI03 Identity & Privilege Abuse](../guide/risks/asi03-identity-privilege-abuse.md) (tokens bound to audience and subject).

## Teaching points

1. **An approval is a credential.** Protect it like one: bind it, limit it, expire it.
2. **Check at time of use, not just time of review.** The human reviewed a call; the system must execute *that* call.
3. **Human-in-the-loop can be bypassed without fooling the human.**

## Extra credit

- [ ] Let an agent legitimately adjust an approved amount (for example, currency rounding). Design a rule that allows that without reopening the TOCTOU hole.
- [ ] Replace the in-memory approval store with a signed token that carries the digest and expiry. What do you still need to store server-side?
- [ ] Add an audit event when an approval is redeemed, linking request, approver and execution.

[Continue to Route 5 :material-arrow-right:](route-5-avalanche-gully.md){ .md-button .md-button--primary }
