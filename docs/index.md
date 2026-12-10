---
title: Home
hide:
  - navigation
  - toc
---

<div class="ae-hero" markdown>

<span class="ae-kicker">OWASP Top 10 for Agentic Applications 2026 · Hands-on workshop</span>

# The Agentic Expedition

Agents read, plan, remember, delegate and act. Each of those is a way up the
mountain for an attacker. Climb all eight camps, break a vulnerable agent at
every one, then rope it back together with defences you can prove work.

<p class="ae-tagline">"The mountain doesn't negotiate. Assume the injection lands, and make sure nothing falls."</p>

[Begin the ascent :material-hiking:](camps/base-camp.md){ .md-button .md-button--primary }
[See the risk map](owasp-map.md){ .md-button }
[Azure Security Guide](guide/index.md){ .md-button }

</div>

<div class="ae-stats" markdown>
<div><strong>10 / 10</strong><span>OWASP ASI risks covered</span></div>
<div><strong>8 + 5</strong><span>Camps + advanced routes</span></div>
<div><strong>0</strong><span>API keys or cloud bills</span></div>
<div><strong>~4 h</strong><span>Base camp to summit</span></div>
</div>

## Why this workshop { #why-this-workshop }

<div class="grid cards" markdown>

-   :material-hammer-wrench:{ .lg .middle } **Learn by breaking**

    ---

    Every camp ships a deliberately vulnerable agent. You exploit it first,
    so you know exactly what the defence has to stop and why.

-   :material-shield-check:{ .lg .middle } **OWASP-aligned**

    ---

    The route follows the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/),
    ASI01 to ASI10, with no gaps. See the [risk map](owasp-map.md).

-   :material-laptop:{ .lg .middle } **Runs anywhere, deterministically**

    ---

    Pure Python, no dependencies, no LLM API keys. A simulated model makes
    every exploit reproducible, so a room of 60 people all see the same breach.

-   :material-domain:{ .lg .middle } **Production patterns, not toy fixes**

    ---

    Intent gates, scoped token exchange, hash-pinned tool supply chains,
    signed agent messages, circuit breakers, kill switches. Each camp maps
    the fix to the platform controls you would use in production.

</div>

## The expedition route { #the-expedition-route }

<div class="ae-map" markdown>
![The Agentic Expedition route map: Base Camp through Camp 7 to the Summit](assets/route-map.svg)
</div>

<div class="grid cards" markdown>

-   :material-tent:{ .lg .middle } **Base Camp · Reading the Mountain**

    ---

    The agent loop, the context window, and the instruction/data boundary.
    Your first exploit lands in five minutes.

    <span class="ae-tags">Fundamentals · Threat modelling</span>

    [:octicons-arrow-right-24: Start here](camps/base-camp.md)

-   :material-snowflake-alert:{ .lg .middle } **Camp 1 · Goal Hijack Glacier**

    ---

    A zero-click email injection hijacks an inbox assistant. Fix it with
    channel separation, an intent gate and egress control.

    <span class="ae-chip">ASI01</span>

    [:octicons-arrow-right-24: Camp 1](camps/camp-1-goal-hijack.md)

-   :material-tools:{ .lg .middle } **Camp 2 · Toolsmith's Ridge**

    ---

    `eval()` calculators, path traversal and unlimited refunds. Make tools
    safe to call with hostile arguments.

    <span class="ae-chip">ASI02</span><span class="ae-chip">ASI05</span>

    [:octicons-arrow-right-24: Camp 2](camps/camp-2-tool-misuse.md)

-   :material-badge-account-horizontal:{ .lg .middle } **Camp 3 · Identity Icefall**

    ---

    A sub-agent inherits the CFO's keys. Fix it with per-agent identity,
    token exchange, audience binding and short lifetimes.

    <span class="ae-chip">ASI03</span>

    [:octicons-arrow-right-24: Camp 3](camps/camp-3-identity.md)

-   :material-package-variant-closed-remove:{ .lg .middle } **Camp 4 · Supply Line Pass**

    ---

    A malicious package update and a poisoned tool description. Fix it
    with hash-pinned lockfiles and metadata scanning.

    <span class="ae-chip">ASI04</span>

    [:octicons-arrow-right-24: Camp 4](camps/camp-4-supply-chain.md)

-   :material-brain:{ .lg .middle } **Camp 5 · Memory Moraine**

    ---

    One customer plants a memory, and days later it pays out in an
    operator's session. Fix it with isolation, provenance and TTLs.

    <span class="ae-chip">ASI06</span>

    [:octicons-arrow-right-24: Camp 5](camps/camp-5-memory.md)

-   :material-access-point-network:{ .lg .middle } **Camp 6 · Whispering Col**

    ---

    Spoofed and replayed agent messages, then a restart storm. Fix it with
    signed envelopes, nonces and circuit breakers.

    <span class="ae-chip">ASI07</span><span class="ae-chip">ASI08</span>

    [:octicons-arrow-right-24: Camp 6](camps/camp-6-multi-agent.md)

-   :material-binoculars:{ .lg .middle } **Camp 7 · Observation Peak**

    ---

    A misleading approval prompt and an agent gone rogue. Fix it with
    honest approval cards, behavioural manifests and a kill switch.

    <span class="ae-chip">ASI09</span><span class="ae-chip">ASI10</span>

    [:octicons-arrow-right-24: Camp 7](camps/camp-7-trust-rogue.md)

-   :material-flag-checkered:{ .lg .middle } **The Summit · Red vs Blue**

    ---

    Run every camp, read the scoreboard, then try to break the secure
    builds while the blue team hardens them.

    <span class="ae-chip ae-chip--flag">ALL</span>

    [:octicons-arrow-right-24: The Summit](camps/summit.md)

</div>

## How every camp works

```mermaid
flowchart LR
    A["1. Deploy<br/>the vulnerable build"] --> B["2. Exploit<br/>watch the audit log"]
    B --> C["3. Fix<br/>layer the defences"]
    C --> D["4. Validate<br/>re-run the same attack"]
    D -. "regression?" .-> C
```

Each camp runs **the same attack** against two builds of the same agent. The
lab prints an audit log and a verdict: <span class="ae-exploited">EXPLOITED</span>
or <span class="ae-defended">DEFENDED</span>. The fix is not done until the
attack that worked in step 2 fails in step 4.

## Quick start

```bash
git clone https://github.com/akashtalole/The-Agentic-Expedition.git
cd The-Agentic-Expedition/labs
python -m camps.base_camp       # your first exploit
python summit.py                # the whole mountain at a glance
```

Python 3.10 or newer is all you need. See [Prerequisites](prerequisites.md) for the details.

## Advanced Routes

Finished the summit? Five [Advanced Routes](advanced/index.md) start from a
system that already has a camp's defence, and get through anyway:
instruction laundering between agents, parameter pollution, poisoning with
plain facts, approval replay, and a runaway agent fleet. Then check what your
SOC would have seen at the [Watchtower](advanced/watchtower.md), and finish
with the [Grand Traverse](advanced/grand-traverse.md): one kill chain, four
attack variants, and five controls to combine.

[Take the Advanced Routes :material-carabiner:](advanced/index.md){ .md-button }

## Take it to production on Azure

The camps teach each risk with a simulated agent. The companion
**[Agentic AI Security Guidance for Azure](guide/index.md)** maps the same
ten risks to Azure services, with Bicep, API Management policy and Python
samples, KQL detections and review checklists.

[Open the Azure guide :material-microsoft-azure:](guide/index.md){ .md-button }
[Secure Agent Baseline](guide/start/baseline.md){ .md-button }
[Model your agent's risks](resources/threat-modeler.md){ .md-button }

## Who should climb

<div class="grid" markdown>

!!! tip "Builders"
    Engineers shipping agents, copilots, MCP servers or multi-agent workflows
    who want concrete patterns rather than slogans.

!!! tip "Defenders"
    AppSec, red teams and security architects who need a shared vocabulary for
    agentic threats and a lab to demonstrate them.

!!! tip "Leaders"
    Platform and risk owners deciding which guardrails are mandatory before
    agents get production access.

</div>

## References

- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [OWASP Agentic Security Initiative](https://genai.owasp.org/initiatives/agentic-security-initiative/)
- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- Inspired by the format of [Sherpa: MCP Security Summit Workshop](https://azure-samples.github.io/sherpa/)

!!! note "Not an official OWASP project"
    This is an independent community workshop that teaches the OWASP Agentic
    Top 10. Risk names and IDs belong to the OWASP GenAI Security Project.
    Read the official guide for the authoritative descriptions.
