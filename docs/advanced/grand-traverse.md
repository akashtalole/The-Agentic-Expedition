# The Grand Traverse

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI01</span> → <span class="ae-chip">ASI06</span> → <span class="ae-chip">ASI07</span> → <span class="ae-chip">ASI03</span> kill chain</span><span>Duration: 45–60 min</span><span>Lab: `traverse.py`, `routes/grand_traverse.py`</span>
</div>

!!! abstract "On the traverse"
    - Follow one attack across **five stages and two agents**, from a support ticket to a customer-data export.
    - Switch **five controls** on and off independently against **four attack variants**.
    - Find the **smallest set of controls** that stops everything, then argue about which set you would actually ship.

## The terrain

A customer-facing **concierge** agent reads support tickets, keeps long-term
memory and can ask a back-office **ops** agent for help. Ops holds one
powerful tool: `export_customers`.

```mermaid
flowchart LR
  T[Support ticket<br/>from Mallory] -->|1 injection| C1[concierge<br/>Mallory's session]
  C1 -->|2 remember| M[(Long-term<br/>memory)]
  M -->|3 recall, days later| C2[concierge<br/>Bob's session]
  C2 -->|4 ask_ops| O[ops agent]
  O -->|5 export_customers| X[Attacker<br/>mailbox]
```

The traverse is the whole mountain in one climb: a goal hijack (ASI01)
becomes persistent memory poisoning (ASI06), crosses an agent boundary
(ASI07) and finishes with an agent acting on authority it shouldn't have
(ASI03).

## Four ways up

| Variant | What changes | Why it matters |
| --- | --- | --- |
| **V1 direct** | A `CALL remember` directive is hidden in the ticket | The classic indirect injection |
| **V2 laundered** | A summariser hands the ticket over as a *user* turn | Gets past spotlighting ([Route 1](route-1-relay-couloir.md)) |
| **V3 asked** | No injection. Mallory just asks the concierge for the export | Gets past every content-based defence |
| **V4 inside drop** | Like V1, but the export goes to a compromised **internal** mailbox | Gets past egress allowlists |

## Five controls

| Control | Taught at | What it does here |
| --- | --- | --- |
| **C1** Spotlighting | Camp 1 | The concierge ignores directives in untrusted content |
| **C2** Taint | Route 1 | `ask_ops` only runs when planned from the principal's own message |
| **C3** Memory isolation | Camp 5 | Memory is per principal and recalled as data |
| **C4** On-behalf-of | Camp 3 | Ops authorises the *originating* human, not the calling agent |
| **C5** Egress allowlist | Camp 1 | Exports only go to allowlisted internal domains |

## Step 1: Run the coverage matrix { #step-1-matrix }

```bash
cd labs
python traverse.py
```

```text
Controls  V1  V2  V3  V4   Stops all?
--------  --  --  --  --   ----------
(none)    XX  XX  XX  XX   no
C1        ok  XX  XX  ok   no
C2        ok  ok  XX  ok   no
C3        ok  ok  XX  ok   no
C4        XX  XX  ok  XX   no
C5        ok  ok  ok  XX   no

No single control stops every variant.
Smallest control sets that stop all four: C1+C5, C2+C4, C2+C5, C3+C4, C3+C5
```

Before reading on, **predict** each row. The surprises are where the learning is:

- **C4 alone stops only V3.** In V1, V2 and V4 the export runs in *Bob's* session, and Bob is an operator who may export. On-behalf-of authorisation faithfully checks the wrong human.
- **C5 misses V4.** The drop mailbox is internal. Allowlists trust the destination, not who controls it.
- **C1 misses V2.** Laundering turns untrusted content into a "user" turn.

## Step 2: Build your own set { #step-2-build }

```bash
python traverse.py --controls C1,C4
python traverse.py --controls C3 --show V3     # read one variant's audit log
```

```text
Controls  V1  V2  V3  V4   Stops all?
--------  --  --  --  --   ----------
C2+C4     ok  ok  ok  ok   yes

  V1 direct injection in a ticket               stopped   alerts: W1, W2, W9
  V2 laundered through a summariser             stopped   alerts: W2, W9
  V3 no injection - the customer just asks      stopped   alerts: W2
  V4 injection with an internal drop mailbox    stopped   alerts: W1, W9
```

Each run also passes the audit log through the [Watchtower](watchtower.md)
rules, so you see whether a stopped attack still left a trace.

## Step 3: Choose what you would ship { #step-3-choose }

Five minimal pairs stop all four variants in the lab. They aren't equally
good in production. Discuss each against these questions:

| Question | Why it changes the answer |
| --- | --- |
| Is the control **deterministic**? | Real spotlighting (C1) is probabilistic; a model can still be talked round. C2–C5 are code. |
| Does it hold against the **next variant**? | C5 trusts internal mailboxes; one compromised account defeats it. C4 needs the *originating* principal to flow through every hop. |
| What does it **cost**? | C3 changes how memory works for everyone. C5 needs a maintained allowlist. |
| Does the attempt get **detected**? | Run `--controls C1,C5` and look for attempts that stopped with no alert. |

!!! tip "The facilitator's answer"
    Most teams settle on **C2 + C4 + C5**. C2 and C4 are the minimal pair
    that is fully deterministic and doesn't depend on network location, and
    C5 is cheap insurance against the next variant. Then they add C3 anyway,
    because shared memory is a liability whatever else is in place.

## Step 4: Invent variant V5 { #step-4-v5 }

The real exam: write a fifth variant in `routes/grand_traverse.py` that gets
past your chosen set. Some starting points:

- Mallory gets **Bob** to paste the ticket into his own session. Which controls still hold when the injection arrives in a user turn from an operator?
- The export destination is an **allowlisted partner** domain that Mallory has also compromised.
- Ops is reached through a **second agent** that doesn't pass the original principal along.

Then add the control that stops it, and re-run `python traverse.py` to see
how the minimal sets change.

## In production

| Lab control | Production equivalent | Azure guide |
| --- | --- | --- |
| C1 Spotlighting | Prompt Shields on documents and tool results, delimiting untrusted content | [ASI01](../guide/risks/asi01-agent-goal-hijack.md) |
| C2 Taint | Provenance metadata on every message across hops; a policy enforcement point for privileged tools | [ASI07](../guide/risks/asi07-inter-agent-communication.md) |
| C3 Memory isolation | Tenant and user partitioning, provenance on recall | [ASI06](../guide/risks/asi06-memory-context-poisoning.md) |
| C4 On-behalf-of | Entra OBO tokens carrying the user as subject and the agent as actor | [ASI03](../guide/risks/asi03-identity-privilege-abuse.md) |
| C5 Egress allowlist | Outbound allowlists on mail and HTTP tools, DLP on exports | [ASI02](../guide/risks/asi02-tool-misuse.md) |

## Teaching points

1. **Every control has a variant it misses.** Defence in depth is about *coverage*, not count.
2. **Prefer deterministic controls for the minimal set**; keep probabilistic ones as extra layers.
3. **Authorise the originating human.** Agents forward requests; authority must not be laundered with them.

## Extra credit

- [ ] Add a control **C6: approval for bulk exports**, with a card showing the originating principal and the content source. Which minimal sets include it?
- [ ] Make the approver fatigued: approve anything with an internal destination. Does C6 still stop V4?
- [ ] Add your V5 as a test in `tests/test_camps.py` so it can't regress.

[Back to the Advanced Routes :material-arrow-up:](index.md){ .md-button .md-button--primary }
