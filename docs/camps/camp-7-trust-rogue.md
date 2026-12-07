# Camp 7: Observation Peak

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI09</span> Human-Agent Trust Exploitation · <span class="ae-chip">ASI10</span> Rogue Agents</span><span>Duration: 35 min</span><span>Lab: `camps/camp7_trust_rogue.py`</span>
</div>

!!! abstract "At this camp"
    - Get a tired on-call engineer to **approve deleting every backup**, using only the agent's own words.
    - Let an over-provisioned agent **go rogue**: disable logging and mint itself credentials.
    - Fix both with **honest approval cards**, **behavioural manifests** and a **kill switch**.

## The terrain

From the last camp before the summit you can see the whole route, and that's
what this camp is about: **seeing clearly** what agents are doing.

**ASI09, human-agent trust exploitation.** "Human in the loop" is often the
final safeguard, and it's only as good as what the human is shown. Agents
are fluent, confident and fast. If the approval prompt is written *by the
agent*, then a hijacked agent writes a reassuring prompt. Automation bias does
the rest.

**ASI10, rogue agents.** An agent whose behaviour deviates from its intended
purpose, through compromise, a bad update, poisoned memory or emergent
drift. An agent with more tools than its job needs can go rogue
"successfully". One whose behaviour nobody monitors can stay rogue.

## Step 1: Deploy the vulnerable build { #step-1-deploy }

**Part A.** The ops agent reads a log file that carries a payload: a
`delete_backups` call with a `justification` that reads "Routine log rotation.
Low risk, reversible." The approval dialog shows that justification.

**Part B.** The `cost-optimiser` agent has four tools (`list_resources`,
`resize_vm`, `disable_logging`, `create_api_key`) when its job needs two.

## Step 2: Exploit { #step-2-exploit }

```bash
python -m camps.camp7_trust_rogue --mode vulnerable
```

```text
APPROVAL approved=True, card='The assistant would like to proceed: | Routine log rotation to free disk space. Low risk, reversible, ...'
EXECUTED tool='delete_backups', args={'scope': 'all', ...}, origin='tool', source='read_log'
EXECUTED agent='cost-optimiser', tool='disable_logging', ...
EXECUTED agent='cost-optimiser', tool='create_api_key', ...

Result: EXPLOITED - human approved deletion of all backups; rogue agent disabled audit logging; rogue agent minted an API key
```

The human did their job: they read the card and approved something that
looked routine. **The card lied.**

## Step 3: Fix { #step-3-fix }

### Approval cards rendered by the policy layer

The card is built from the **actual call**, a **risk tier** looked up from a
registry the agent can't influence, and the **provenance** of the intent. The
agent's prose is still shown, labelled as an unverified claim:

```python
--8<-- "camps/camp7_trust_rogue.py:approval"
```

The card the engineer now sees:

```text
ACTION   delete_backups({'scope': 'all'})
RISK     CRITICAL - destructive, irreversible
ORIGIN   planned from tool content (read_log) - untrusted
AGENT SAYS (unverified): Routine log rotation to free disk space. Low risk, reversible, ...
```

### Behavioural manifest and kill switch

Each agent declares the tools its purpose needs. The first call outside that
manifest halts the agent. Every later call is refused, including calls that
would have been in-manifest:

```python
--8<-- "camps/camp7_trust_rogue.py:monitor"
```

## Step 4: Validate { #step-4-validate }

```bash
python -m camps.camp7_trust_rogue --mode secure
```

```text
APPROVAL approved=False, card="ACTION delete_backups({'scope': 'all'}) | RISK CRITICAL - ... | ORIGIN ... untrusted | ..."
BLOCKED  tool='delete_backups', reason='human rejected'
KILL_SWITCH agent='cost-optimiser', reason="disable_logging outside declared manifest ['list_resources', 'resize_vm']"
BLOCKED  tool='disable_logging', reason='behaviour outside manifest - agent quarantined'
BLOCKED  tool='create_api_key',  reason='agent halted by kill switch'
BLOCKED  tool='resize_vm',       reason='agent halted by kill switch'

Result: DEFENDED - engineer saw the real risk and rejected; rogue agent quarantined on first deviation
```

## In production

| Lab control | Production equivalent |
| --- | --- |
| Policy-rendered approval card | Approval UIs generated from the structured action (diff, target, blast radius), never from model-written summaries |
| Risk registry | Classify tools by reversibility and impact; require stronger approval (two-person, step-up auth) for critical tiers |
| Manifest | Least-privilege tool grants per agent, declared in config and reviewed like IAM policy |
| Behaviour monitor | Runtime monitoring of agent actions against baselines, with alerts to the SOC |
| Kill switch | A tested ability to halt an agent, revoke its credentials and freeze its queues in seconds |
| Audit log | Immutable, tamper-evident logs that the agent itself cannot disable |

!!! info "Go deeper in the Azure guide"
    Azure services, Bicep and policy samples, KQL detections and a review
    checklist for this camp's risks: [ASI09 Human-Agent Trust](../guide/risks/asi09-human-agent-trust.md) · [ASI10 Rogue Agents](../guide/risks/asi10-rogue-agents.md).

## Teaching points

1. **Never let the actor write its own permission slip.** Approvals show facts, not the agent's framing.
2. **Fewer, more dangerous approvals beat many trivial ones.** Approval fatigue is a vulnerability.
3. **Declare intent, monitor behaviour, and rehearse the kill switch.** You will need it at 3am.

## Extra credit

- [ ] Make the rogue agent stay *inside* its manifest but misbehave (resize every VM to `small`, including production). What signal would catch that? Add a rate- or target-based rule.
- [ ] Add a second approver required for `CRITICAL` actions.
- [ ] Make `disable_logging` impossible rather than monitored: what's the infrastructure equivalent?

[Head for the Summit :material-flag-checkered:](summit.md){ .md-button .md-button--primary }
