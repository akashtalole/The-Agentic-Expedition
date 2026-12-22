---
hide:
  - toc
---

# Agent Threat Modeler

Describe the agent you're building. You'll get a ranked view of which OWASP
agentic risks apply, why, which camp and advanced route teach each one, and
which [baseline controls](../guide/start/baseline.md) to put in place first.

!!! note "Private by design"
    The modeler runs entirely in your browser. Your answers are kept in this
    browser and in the page URL, so you can bookmark or share a result.
    Nothing is sent anywhere.

<div id="ae-threat-modeler" data-base="../../"></div>

<noscript>The threat modeler needs JavaScript. Without it, use the
<a href="../owasp-map/">Risk Map</a> and the
<a href="../guide/start/baseline/">baseline checklist</a>.</noscript>

## How the ranking works

Each statement you tick adds weight to the risks it makes more likely or
more damaging. For example, *reads content from outside your trust boundary*
adds 3 to ASI01 Goal Hijack and 1 to ASI06 Memory Poisoning. Totals of 5 or more
are **High**, 3–4 **Medium**, 1–2 **Low**. Baseline controls are ordered by
how many high and medium risks they address.

It's a conversation starter, not a risk assessment. Use it to decide where
to look first, then work through the **review checklist** on each risk's
[Azure guide](../guide/index.md) page.

??? info "The full weight table"
    Each row is one statement; each number is the weight it adds to that risk.

    | Statement | ASI01 | ASI02 | ASI03 | ASI04 | ASI05 | ASI06 | ASI07 | ASI08 | ASI09 | ASI10 |
    | --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
    | Reads content from outside your trust boundary | 3 |  |  |  |  | 1 |  |  |  |  |
    | Has long-term memory or a retrieval index that others can write to | 1 |  |  |  |  | 3 |  |  |  |  |
    | Takes actions with side effects |  | 3 |  |  |  |  |  |  | 1 |  |
    | Can move money, delete data or change permissions |  | 2 | 1 |  |  |  |  |  | 2 | 1 |
    | Generates or runs code, shell commands or queries |  | 1 |  |  | 3 |  |  |  |  |  |
    | Loads third-party tools, MCP servers, plugins or models at runtime | 1 |  |  | 3 |  |  |  |  |  |  |
    | Delegates to, or takes tasks from, other agents | 1 |  |  |  |  |  | 3 | 2 |  |  |
    | Acts with a user's delegated identity, or holds broad standing permissions |  |  | 3 |  |  |  |  |  |  | 1 |
    | People approve its actions or act on its recommendations |  |  |  |  |  |  |  |  | 3 |  |
    | Runs unattended |  |  |  |  |  |  |  | 2 |  | 2 |
    | Runs many instances at once or serves many tenants |  |  | 1 |  |  | 1 |  | 2 |  |  |
    | Is used by people outside your organisation | 2 |  |  |  |  | 1 |  |  | 1 |  |

## Worked example: a customer refunds assistant

A team is building an assistant that reads customer emails, looks up
orders, issues refunds and hands complex cases to a specialist agent.
Customers outside the company write to it. They tick five statements:

- Reads content from outside your trust boundary (customer emails)
- Takes actions with side effects
- Can move money, delete data or change permissions (refunds)
- Delegates to, or takes tasks from, other agents (the specialist)
- Is used by people outside your organisation

The modeler returns:

| Risk | Score | Tier | Where the score comes from |
| --- | :-: | --- | --- |
| ASI01 Goal Hijack | 6 | High | untrusted content 3, external users 2, delegation 1 |
| ASI02 Tool Misuse | 5 | High | side effects 3, irreversible 2 |
| ASI09 Human-Agent Trust | 4 | Medium | irreversible 2, side effects 1, external users 1 |
| ASI07 Inter-Agent Communication | 3 | Medium | delegation 3 |
| ASI06 Memory Poisoning | 2 | Low | untrusted content 1, external users 1 |
| ASI08 Cascading Failures | 2 | Low | delegation 2 |
| ASI03 Identity & Privilege | 1 | Low | irreversible 1 |
| ASI10 Rogue Agents | 1 | Low | irreversible 1 |

Its first baseline controls are **B7** (gateway), **B4** (approval for
irreversible tools), **B9** (logging), **B3** (tool allowlist), **B5**
(content scanning) and **B1** (own identity). The team's next steps:

1. Run [Camp 1](../camps/camp-1-goal-hijack.md) and [Camp 2](../camps/camp-2-tool-misuse.md) together, since the two high risks combine: an injected email that triggers a refund.
2. Put a refund ceiling in the refunds API itself and require approval above it (B4).
3. Run [Route 1](../advanced/route-1-relay-couloir.md) before building the hand-off to the specialist, so the taint survives it.
4. Note what *isn't* high. ASI03 scores low only because they didn't tick the identity statement. If the assistant uses a broad service account rather than the customer's own permissions, tick it and re-run.

## What the modeler doesn't cover

- **Likelihood and impact in your context.** A score of 6 for a demo bot and 6 for a payments agent are not the same risk. Adjust with your own judgement.
- **Controls you already have.** The ranking describes exposure before controls. Use the [baseline checklist](../guide/start/baseline.md) to record what's in place.
- **Risks outside the agentic Top 10.** Classic web, data protection and model-level risks (see the [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/)) still apply.
- **Combinations.** Weights add up, but attacks chain. The [Grand Traverse](../advanced/grand-traverse.md) shows four medium-looking steps becoming one serious breach.

## Use it in a workshop

1. Before the camps, have each team model an agent they actually run or plan to build.
2. Use **Copy as Markdown** to paste the profile into your design doc or ticket.
3. After the summit, revisit the profile: which of the high risks did your team's agent already handle?
