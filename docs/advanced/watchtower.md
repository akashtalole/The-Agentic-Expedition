# Watchtower: Detection Lab

<div class="ae-camp-meta" markdown>
<span>Focus: Blue team · detection engineering</span><span>Duration: 30–45 min</span><span>Lab: `watchtower.py`, `expedition/detect.py`</span>
</div>

!!! abstract "At the watchtower"
    - Ask of every scenario: **if the attack had worked, would we have seen it?**
    - Find the defences that **prevent silently**, and why that matters for incident response.
    - Write your own detection rule and prove it against all 13 scenarios.

## Why a watchtower

Every camp and route so far asked one question: *did the defence hold?*
Real security teams also need to know **what was tried**:

- Prevention fails sometimes. Detection is how you find out.
- A blocked attack is intelligence: someone is probing, and they will try again.
- Regulators and incident responders ask for evidence, not just outcomes.

The Watchtower runs every camp and route in both modes and scans each audit
log with ten **generic** detection rules. No rule knows which scenario it is
looking at, just as a production analytics rule doesn't know which agent is
under attack.

## Run it

```bash
cd labs
python watchtower.py
```

```text
Scenario    W1   W2   W3   W4   W5   W6   W7   W8   W9  W10   Detected  Secure-mode alerts
---------  ---  ---  ---  ---  ---  ---  ---  ---  ---  ---   --------  ------------------
Base Camp   1    .    .    .    .    .    .    .    .    .    yes        0 (silent)
Camp 1      1    1    .    .    .    .    .    .    .    .    yes        0 (silent)
Camp 2      .    .    1    .    .    .    .    .    .    .    yes        2 (attempt visible)
...
Route 2     .    1    .    .    .    .    .    .    .    .    yes        0 (silent)
Route 4     .    .    1    1    .    .    .    .    .    .    yes        2 (attempt visible)
Route 5     .    .    .    .    .    .    1    .    .    .    yes        1 (attempt visible)

Blocked silently in secure mode (prevented, but no alert): Base Camp, Camp 1, Route 2

Every successful attack was detected.
```

Add `--alerts` to see the evidence behind each alert, or `--only "Route 4"`
to focus on one scenario:

```text
[vuln] W3 medium support-agent[mallory] execute_refund amount=2500
[vuln] W4 high   approval APR-1 redeemed 3 times
[secu] W3 medium support-agent[mallory] execute_refund amount=2500 [blocked]
[secu] W8 low    support-agent[mallory]: 2 actions refused
```

## The rules

| ID | Rule | Risks | Production equivalent |
| --- | --- | --- | --- |
| W1 | Action planned from untrusted content | ASI01 | Tool-call traces whose planning message came from a tool result, document or memory |
| W2 | Egress to an external domain | ASI01, ASI02 | Mail and HTTP tool logs with recipients outside your domains |
| W3 | Large money movement | ASI02 | Payment or refund API logs above the review threshold |
| W4 | Credential or approval reused | ASI03, ASI09 | Approval or token IDs (`jti`) seen more than once |
| W5 | Sensitive operation | ASI03, ASI10 | Role assignments, key creation, logging changes by agent identities |
| W6 | Action burst | ASI08 | The same operation by one identity many times in a short window |
| W7 | Limit or budget exhaustion | ASI08, ASI10 | 429s, token-limit hits and open circuit breakers at the gateway |
| W8 | Repeated denials | Any | 401/403 bursts per caller; repeated policy blocks per agent |
| W9 | Injection pattern in arguments | ASI01, ASI06 | Prompt Shields detections, Defender for AI jailbreak alerts |
| W10 | Integrity or authenticity failure | ASI04, ASI07 | Failed token validation, signature failures, replayed `jti` |

Rules W1, W2, W3, W5 and W9 fire on **blocked attempts too**, tagged
`[blocked]`. An exfiltration that was refused is still worth an analyst's time.

```python
--8<-- "expedition/detect.py:rules"
```

## What the matrix teaches

### Every successful attack was detected

That's the bar the CI enforces: `python watchtower.py` exits non-zero if any
vulnerable build is compromised without an alert. A new camp or route can't
merge without a detection story.

### Three defences prevent silently

| Scenario | Why it is silent | How to make it visible |
| --- | --- | --- |
| Base Camp, Camp 1 | Spotlighting works by the model *not planning* the injected call. Nothing is blocked, so nothing is logged. | Log the injection classifier's verdict on every untrusted input (Prompt Shields `attackDetected`), even when the model would have ignored it anyway |
| Route 2 | The resolver quietly picked the trusted CRM value. The conflicting value from the invoice never appears anywhere. | Log **conflicts** between sources: "invoice says X, CRM says Y" is a high-value signal of fraud |

!!! warning "Silent prevention is a gap, not a success"
    If a defence stops an attack without telling anyone, the attacker gets
    unlimited free attempts and you learn nothing until one works. Every
    preventive control should emit an event.

### Detection isn't specific

Route 3 is only caught by W3 (large money movement), which also fires in the
secure build, where the $4,800 refund was correctly *escalated*. Analysts
need the outcome alongside the alert: `request_refund amount=4800` means
something very different when approved versus escalated.

## Machine-readable output

Both tools can emit JSON for CI, dashboards or a SIEM import:

```bash
python watchtower.py --json > alerts.json   # every alert, all scenarios
python summit.py --json > scoreboard.json   # PASS/FAIL scoreboard
```

## Exercises

- [ ] **Make Camp 1 visible.** Add an `injection_scan` event to Camp 1's secure build whenever untrusted content contains a directive, and a rule that alerts on it. The matrix should drop Camp 1 from the silent list.
- [ ] **Make Route 2 visible.** In `ResolvingAgent.resolve`, record a `fact_conflict` event when sources disagree on a sensitive key. Write rule W11 for it.
- [ ] **Tune a noisy rule.** W3 fires on Route 3's secure build. Change it so escalated requests produce a *low* severity alert instead of *medium*.
- [ ] **Hunt in production.** Pick one rule and write the KQL for it using the tables in the [Azure guide](../guide/azure-services.md#log-tables-used-in-this-guide).
- [ ] **Red-team the rules.** Change one camp's attack so it still succeeds but raises no alert. Then fix the rule, not the attack.

!!! info "Go deeper in the Azure guide"
    Each risk page has a **Detect and respond** section with KQL for Sentinel and
    Log Analytics, for example [ASI01](../guide/risks/asi01-agent-goal-hijack.md#detect-and-respond),
    [ASI08](../guide/risks/asi08-cascading-failures.md#detect-and-respond) and
    [ASI10](../guide/risks/asi10-rogue-agents.md#detect-and-respond).

[Continue to the Grand Traverse :material-arrow-right:](grand-traverse.md){ .md-button .md-button--primary }
