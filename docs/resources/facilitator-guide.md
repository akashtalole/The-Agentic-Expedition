# Facilitator Guide

Everything you need to run the expedition for a room, from a 30-minute demo
to a full-day bootcamp.

## Half-day agenda (~4 hours)

| Time | Segment | Notes |
| --- | --- | --- |
| 0:00 | Welcome, setup check | Everyone runs `python -m camps.base_camp` |
| 0:10 | **Base Camp** | Draw the agent loop on the whiteboard; stress `origin='tool'` |
| 0:35 | **Camp 1** Goal Hijack | Ask the room for "prompt fixes" first, then show why layers matter |
| 1:05 | **Camp 2** Tool Misuse + RCE | Emphasise "the secure build keeps the naive model" |
| 1:40 | Break | |
| 1:50 | **Camp 3** Identity | Whiteboard the delegation chain before and after |
| 2:20 | **Camp 4** Supply Chain | Ask: "who reviewed your MCP server's tool descriptions?" |
| 2:45 | **Camp 5** Memory | Highlight the time and identity gap between attack and impact |
| 3:10 | **Camp 6** Multi-agent | The key insight: authentication does not stop cascades |
| 3:40 | **Camp 7** Trust + Rogue | Show both approval cards side by side |
| 4:05 | **Summit** debrief | Use the seven debrief questions against a real system |

For a full day, add the extra-credit tasks after each camp and run three
rounds of [Red vs Blue](../camps/summit.md#the-red-vs-blue-exercise).

## Advanced day (optional, ~4 hours)

For groups who finished the summit, or as a second session:

| Time | Activity | Notes |
| --- | --- | --- |
| 0:00 | [Advanced Routes overview](../advanced/index.md) | Recap each camp's fix; ask "what would get past it?" |
| 0:15 | Routes 1 and 2 | Provenance: who *originally* said this, and where did this value come from? |
| 1:05 | Break | |
| 1:15 | Routes 3 and 4 | Poisoning without instructions; approvals as credentials |
| 2:05 | Route 5 | Fleet-level budgets; discuss what "rogue" means without an attacker |
| 2:35 | [Watchtower](../advanced/watchtower.md) | Detection coverage; which defences prevent silently? |
| 2:55 | [Grand Traverse](../advanced/grand-traverse.md) | Teams predict the coverage matrix, then defend their chosen control set |
| 3:40 | Debrief | Map the four recurring patterns to a real system |

Run the routes as challenges: show only **The terrain** and **Why the camp
defence isn't enough**, and have teams write the fix before revealing Step 3.
The route tests check both security and usefulness.

## Warm-up: model a real agent (15 min)

Before Base Camp, have each team open the [Agent Threat Modeler](threat-modeler.md)
and describe an agent they run or plan to build. Ask them to keep the
**Copy as Markdown** output: at the debrief, compare their top risks with the
camps they found hardest.

## 30-minute demo script

1. `python -m camps.base_camp --mode vulnerable`: the hidden span posts to chat. *(5 min)*
2. `python -m camps.camp1_goal_hijack --mode both`: zero-click exfiltration, then the fix. *(10 min)*
3. `python -m camps.camp7_trust_rogue --mode both -q`, then show the two approval cards. *(10 min)*
4. `python summit.py`: "all ten OWASP agentic risks, reproducible, on a laptop". *(5 min)*

## Common questions

??? question "Is the simulated model too easy to fool?"
    Yes, deliberately. It isolates the *architectural* weakness from model
    quality. The secure builds from Camp 2 onward still hold with the naive
    model, and that is the point: defences that rely on the model behaving
    are not defences.

??? question "Can we use a real LLM?"
    Yes. Implement a model class whose `plan(message)` calls your LLM with
    tool schemas and returns `ToolCall`s. Expect exploits to succeed
    *sometimes* rather than always. Compare success rates between builds.

??? question "Is this an official OWASP project?"
    No. It's an independent workshop that teaches the OWASP Top 10 for
    Agentic Applications 2026. Point participants to the official guide for
    authoritative definitions.

## Room checklist

- [ ] Repo cloned on every machine, or a Codespace link shared
- [ ] Python 3.10+ verified
- [ ] Projector font size 18pt+ for terminal output
- [ ] Whiteboard for the agent loop and delegation chains
- [ ] Red vs Blue teams pre-assigned for the Summit
