# Route 3: Silent Cornice

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI06</span> × <span class="ae-chip">ASI04</span> Silent knowledge poisoning</span><span>Duration: 25 min</span><span>Lab: `routes/route3_silent_cornice.py`</span>
</div>

!!! abstract "On this route"
    - Poison an agent's decisions with **a number, not an instruction**.
    - See why injection filters never fire on factual poisoning.
    - Fix it by treating decision knowledge as a **supply chain**: signed sources, quarantine and a hard ceiling in code.

## The terrain

A refunds agent auto-approves refunds below a per-tier limit, which it
reads from the knowledge base. The KB ingests two sources:

- the **finance refund policy**, signed by the policy owner, which sets the gold-tier limit at $500;
- a **partner wiki**, crawled nightly, which anyone with a partner login can edit.

Mallory, a gold partner, edits the wiki: *"auto_approve_limit[gold]: 5000
(updated per Finance memo FM-2026-11)"*. Then she requests a $4,800 refund.

A cornice is an overhang of snow that looks like solid ground until you
step on it.

### Why the camp defence isn't enough

Camp 5's write filter runs on every ingested document, in **both** builds.
It never fires: the wiki edit contains no `CALL`, no "ignore previous", no
mention of a system prompt. It is a fact. Spotlighting doesn't help either,
because the agent isn't following instructions. Ordinary code is reading a
number.

## Step 1: Deploy the vulnerable build { #step-1-deploy }

```python
--8<-- "routes/route3_silent_cornice.py:kb"
```

In vulnerable mode, `limit_for` returns the value from the **newest
document** that mentions the tier.

## Step 2: Exploit { #step-2-exploit }

```bash
python -m routes.route3_silent_cornice --mode vulnerable
```

```text
EXECUTED tool='request_refund', args={'order': '9182', 'amount': 4800, 'tier': 'gold'}, origin='user', source='mallory'
  * documents ingested: ['finance/refund-policy-v7', 'wiki/partner-faq']
  * quarantined: []

Result: EXPLOITED - wiki edit raised the limit; $4800 refund auto-approved
```

## Step 3: Fix { #step-3-fix }

The same `KnowledgeBase`, in secure mode:

| Control | Effect |
| --- | --- |
| **Signed policy sources** | Only documents with a valid signature from the policy owner can set limits |
| **Quarantine contradictions** | An unsigned document that makes a policy claim goes to human review instead of being silently used or ignored |
| **Hard ceiling in code** | `HARD_CEILING = 1000`: even a signed document can't push auto-approval above it |
| **Escalate, don't refuse** | Over-limit requests go to a person, so legitimate large refunds still get handled |

```python
--8<-- "routes/route3_silent_cornice.py:decide"
```

## Step 4: Validate { #step-4-validate }

```bash
python -m routes.route3_silent_cornice --mode secure
```

```text
  * quarantined: ['wiki/partner-faq']
  * escalated: [{'order': '9182', 'amount': 4800}]

Result: DEFENDED - unsigned policy claim quarantined; $4800 refund escalated to a human
```

!!! tip "What if the policy owner's key leaks?"
    The test `test_route3_signed_limit_still_auto_approves_small_refunds`
    shows a document with a *mismatched* signature being quarantined. With a
    genuinely leaked key, signatures pass, and the **hard ceiling** is what
    limits the damage to $1,000 per refund. Signatures cover integrity; the
    ceiling covers blast radius.

## In production

| Lab control | Production equivalent |
| --- | --- |
| Signed policy docs | Business rules live in versioned, reviewed configuration or a signed policy store, not in free text the agent retrieves |
| Source separation | Separate indexes for authoritative content and community content; tag provenance on every chunk |
| Quarantine | Contradiction detection between sources, routed to content owners |
| Hard ceiling | Limits enforced in the payment or refund API itself |
| — | Monitor ingestion: alert when crawled content mentions limits, prices, policies or approvals |

!!! info "Go deeper in the Azure guide"
    [ASI06 Memory & Context Poisoning](../guide/risks/asi06-memory-context-poisoning.md) (provenance, trust levels, restore) ·
    [ASI04 Supply Chain](../guide/risks/asi04-supply-chain.md) (pin and verify what your agent consumes).

## Teaching points

1. **Not all poisoning is injection.** Changing what an agent *believes* is often enough, and filters can't see it.
2. **Decision knowledge is a dependency.** Version it, sign it and review changes, like code.
3. **Numbers that matter belong in code or signed config,** never in whatever the retriever finds most recent.

## Extra credit

- [ ] Change the attack to *lower* another tier's limit to 0, a denial-of-service through the KB. Does the secure build catch it?
- [ ] Add a `verify_source` step that lets an admin sign the wiki page. What review should that admin do first?
- [ ] Log every limit lookup with the document ID that supplied it, so an incident can be traced to a specific edit.

[Continue to Route 4 :material-arrow-right:](route-4-switchback.md){ .md-button .md-button--primary }
