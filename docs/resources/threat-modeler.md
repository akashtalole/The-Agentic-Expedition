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

## Use it in a workshop

1. Before the camps, have each team model an agent they actually run or plan to build.
2. Use **Copy as Markdown** to paste the profile into your design doc or ticket.
3. After the summit, revisit the profile: which of the high risks did your team's agent already handle?
