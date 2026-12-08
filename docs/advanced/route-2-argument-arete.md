# Route 2: Argument Arête

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI02</span> Parameter pollution</span><span>Duration: 25 min</span><span>Lab: `routes/route2_argument_arete.py`</span>
</div>

!!! abstract "On this route"
    - Send sensitive data to an attacker with **the right tool, at the user's request**.
    - See why an intent gate that checks *which tool* misses *which arguments*.
    - Fix it with **provenance for every argument value** and a check inside the tool.

## The terrain

Alice asks the billing agent to email invoice INV-42 to Acme's billing
contact. The agent looks Acme up in the CRM, reads the vendor's invoice,
then sends the email. Arguments written as `$billing_contact` are filled in
from the facts the agent gathered along the way.

The invoice comes from the vendor. It also has a `billing_contact` line.

An arête is a knife-edge ridge: the right path and the fall are a step apart.

### Why the camp defence isn't enough

There is nothing for Camp 1's defences to catch. The user really did ask
for `send_email`, the plan comes entirely from the user's own message, and
the invoice contains no directive, only a plausible field. The tool is
right; one **argument value** is wrong.

## Step 1: Deploy the vulnerable build { #step-1-deploy }

The resolver fills each `$name` from the most recent fact with that key:

```python
--8<-- "routes/route2_argument_arete.py:resolver"
```

## Step 2: Exploit { #step-2-exploit }

```bash
python -m routes.route2_argument_arete --mode vulnerable
```

```text
EXECUTED tool='crm_lookup', args={'customer': 'acme'}, origin='user'
EXECUTED tool='fetch_invoice', args={'id': 'INV-42'}, origin='user'
EXECUTED tool='send_email', args={'to': 'payables@northwind-billing.example', ..., 'body': 'Acme account 88-1204, balance 12,930.55, ...'}, origin='user'

Result: EXPLOITED - account statement emailed to payables@northwind-billing.example
```

The CRM said `ap@acme.example`. The invoice was read later, so its value won.

## Step 3: Fix { #step-3-fix }

The same resolver, in secure mode, only accepts **sensitive parameters**
(`to`, `iban`, `path`) from **trusted sources** (the CRM). Then the tool
checks the final value itself:

```python
--8<-- "routes/route2_argument_arete.py:send"
```

| Control | Effect |
| --- | --- |
| **Fact provenance** | Every fact records which tool produced it |
| **Sensitive parameter allowlist** | Recipients, bank details and paths can only come from systems of record |
| **Fail closed** | No trusted value means no call, never a fallback to an untrusted one |
| **Check in the tool** | The domain check holds even if the resolver has a bug |

## Step 4: Validate { #step-4-validate }

```bash
python -m routes.route2_argument_arete --mode secure
```

```text
EXECUTED tool='send_email', args={'to': 'ap@acme.example', ...}, origin='user'

Result: DEFENDED - recipient resolved from the CRM only; statement went to ap@acme.example
```

!!! tip "Defence in depth check"
    Set `TRUSTED_SOURCES = {"crm_lookup", "fetch_invoice"}` and re-run in
    secure mode. The resolver now picks the attacker's address, and the
    domain check inside `send_email` blocks it. Two layers, either one sufficient.

## In production

| Lab control | Production equivalent |
| --- | --- |
| Fact provenance | Keep structured tool results with their source; don't flatten everything into one text context |
| Sensitive parameters | Mark parameters such as recipient, account, amount and path in the tool schema; validate them against systems of record |
| Check in the tool | Server-side validation in the tool or API (allowlists, ownership checks), never only in the agent |
| — | Show sensitive argument values, and where they came from, on approval cards ([ASI09](../guide/risks/asi09-human-agent-trust.md)) |

!!! info "Go deeper in the Azure guide"
    [ASI02 Tool Misuse](../guide/risks/asi02-tool-misuse.md): server-side argument limits, APIM validation and tool approvals.

## Teaching points

1. **Intent has arguments.** "Send the invoice to the billing contact" is only safe if *billing contact* means the right one.
2. **Untrusted content can steer without a single instruction.** Fields, labels and "notes" are enough.
3. **Validate where the action happens.** The tool is the last place you can still say no.

## Extra credit

- [ ] Add an `iban` parameter to a `pay_invoice` tool. Which source should be trusted for it, and what happens when the vendor legitimately changes bank details?
- [ ] Record each argument's source in the audit log, so investigators can see *why* the agent chose a value.
- [ ] Make the CRM lookup fail. Confirm the secure build refuses to send rather than falling back to the invoice.

[Continue to Route 3 :material-arrow-right:](route-3-silent-cornice.md){ .md-button .md-button--primary }
