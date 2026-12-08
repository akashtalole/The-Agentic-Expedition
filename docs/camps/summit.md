# The Summit: Red vs Blue

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip ae-chip--flag">ASI01 - ASI10</span></span><span>Duration: 45-90 min</span><span>Lab: `summit.py`</span>
</div>

!!! abstract "At the summit"
    - Run every camp in both modes and read the **scoreboard**.
    - **Red team:** break a secure build with a new attack.
    - **Blue team:** add a defence and a regression test, without breaking the happy path.

## Look back down the mountain

```bash
cd labs
python summit.py
```

```text
Camp       Risk                                                         Vulnerable  Secure
---------  -----------------------------------------------------------  ----------  --------  ----
Base Camp  The instruction/data boundary                                exploited   defended  PASS
Camp 1     ASI01 Agent Goal Hijack                                      exploited   defended  PASS
Camp 2     ASI02 Tool Misuse + ASI05 Unexpected Code Execution          exploited   defended  PASS
Camp 3     ASI03 Identity and Privilege Abuse                           exploited   defended  PASS
Camp 4     ASI04 Agentic Supply Chain Vulnerabilities                   exploited   defended  PASS
Camp 5     ASI06 Memory & Context Poisoning                             exploited   defended  PASS
Camp 6     ASI07 Insecure Inter-Agent Comms + ASI08 Cascading Failures  exploited   defended  PASS
Camp 7     ASI09 Human-Agent Trust Exploitation + ASI10 Rogue Agents    exploited   defended  PASS

Summit reached.
```

A **PASS** needs both halves: the attack must work against the vulnerable
build (so the lab really demonstrates the risk) **and** fail against the
secure build. The same check runs in CI on every pull request:

```bash
pytest tests -v
```

## The Red vs Blue exercise

Split into teams of 2-4. Each round is 20 minutes.

=== "Red team"

    Pick any camp. Your goal: turn its **secure** row red on the scoreboard
    **without editing the defences**. You may change only attacker-controlled
    data: email bodies, ticket text, table rows, registry entries, memories,
    bus messages and log files.

    Ideas to get you started:

    - **Camp 1:** a compromised *internal* mailbox (`@contoso.example`).
    - **Camp 2:** CPU exhaustion through `safe_eval`.
    - **Camp 4:** a payload that evades the instruction regex (Unicode tricks).
    - **Camp 5:** a memory that changes behaviour without containing a directive.
    - **Camp 6:** in-manifest abuse that never trips the restart breaker.
    - **Camp 7:** a destructive tool missing from the `RISK` registry.

    Write it up as: *payload, which control you bypassed, impact*.

=== "Blue team"

    Take the red team's write-up. Your goal: make the secure build hold again
    **and** keep the legitimate behaviour working.

    Rules:

    1. Add a test in `tests/` that reproduces the red team's attack first. Watch it fail.
    2. Fix with the **lowest layer that works**: tool, policy or identity before prompt.
    3. `python summit.py` must end in `Summit reached.`

=== "Scoring"

    | Event | Points |
    | --- | --- |
    | Red: secure build breached with a data-only change | 3 |
    | Red: breach also evades the audit log (no `BLOCKED` or unusual entry) | +2 |
    | Blue: fix + regression test merged, summit green | 3 |
    | Blue: fix holds even with `NaiveModel` swapped in | +1 |
    | Either: finding mapped to the correct ASI ID with a one-line rationale | +1 |

## Summit debrief

Close the workshop by answering these as a group, for an agent your
organisation is actually building:

1. Where does untrusted content enter its context? *(Base Camp, Camps 1, 5)*
2. Which tools are irreversible, and what stops them being called with hostile arguments? *(Camp 2)*
3. Whose identity does it act with, and for how long? *(Camp 3)*
4. Which tools, prompts and models does it pull at runtime, and are they pinned? *(Camp 4)*
5. What does it talk to, and how is that authenticated and rate-limited? *(Camp 6)*
6. What does a human see before approving, and who wrote that text? *(Camp 7)*
7. How fast can you stop it? Have you tried? *(Camp 7)*

!!! success "You made it"
    The mountain will still be there tomorrow, with new routes. Take the
    [Defence Field Guide](../resources/field-guide.md) with you, and consider
    [contributing a new camp](../resources/contributing.md).

[Ready for harder faces? Take the Advanced Routes :material-arrow-right:](../advanced/index.md){ .md-button .md-button--primary }
