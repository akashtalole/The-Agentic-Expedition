---
title: Azure Security Guide
hide:
  - navigation
  - toc
---

<div class="ae-hero ae-hero--guide" markdown>

<span class="ae-kicker">Companion guide · OWASP Top 10 for Agentic Applications 2026</span>

# Agentic AI Security Guidance for Azure

The workshop teaches you to break and fix agents in a lab. This guide is the
production version: for each of the ten OWASP agentic risks, it covers the
Azure controls, deployable samples, detection queries and a review checklist.

[Browse the Top 10 :material-format-list-numbered:](#the-top-10){ .md-button .md-button--primary }
[Minimum safe baseline](start/baseline.md){ .md-button }

</div>

## Choose a path

<div class="grid cards" markdown>

-   :material-sitemap:{ .lg .middle } **Architect**

    ---

    Start with the [reference architecture](start/reference-architecture.md),
    then the [Azure services matrix](azure-services.md) to see which control
    covers which risk.

-   :material-code-braces:{ .lg .middle } **Developer**

    ---

    Go straight to a risk page. Each has Bicep, API Management policy and
    Python samples under **Implement**.

-   :material-shield-search:{ .lg .middle } **Security reviewer**

    ---

    Use the [minimum safe baseline](start/baseline.md) as a gate, then the
    **Review checklist** at the end of every risk page. Checklist IDs are stable.

-   :material-hiking:{ .lg .middle } **Workshop attendee**

    ---

    Every risk page ends with **Try it hands-on**, linking to the
    [Expedition camp](../index.md#the-expedition-route) where you exploit and fix it.

-   :material-clipboard-check-outline:{ .lg .middle } **Not sure where to start?**

    ---

    Describe your agent in the [Agent Threat Modeler](../resources/threat-modeler.md)
    and get the risks that apply to it, ranked, with the pages to read first.

</div>

## The Top 10 { #the-top-10 }

The coverage label shows **how much of the risk native Azure services cover**.
It is not a measure of severity. **Full** means managed controls exist for the
core mitigations. **Partial** means Azure covers some layers and the rest is
application design. **New guidance** means the controls are mostly patterns
you build yourself.

| ID | Risk | Primary Azure controls | Coverage | Hands-on |
| --- | --- | --- | --- | --- |
| [ASI01](risks/asi01-agent-goal-hijack.md) | Agent Goal Hijack | Prompt Shields (document attacks, Spotlighting), Foundry guardrails, APIM `llm-content-safety` | <span class="ae-badge ae-badge--full">Full</span> | [Camp 1](../camps/camp-1-goal-hijack.md) |
| [ASI02](risks/asi02-tool-misuse.md) | Tool Misuse and Exploitation | Foundry MCP `allowed_tools` + `require_approval`, Task Adherence, APIM rate limits | <span class="ae-badge ae-badge--full">Full</span> | [Camp 2](../camps/camp-2-tool-misuse.md) |
| [ASI03](risks/asi03-identity-privilege-abuse.md) | Identity and Privilege Abuse | Entra Agent ID, managed identities, OBO, Key Vault RBAC, Conditional Access for agents | <span class="ae-badge ae-badge--full">Full</span> | [Camp 3](../camps/camp-3-identity.md) |
| [ASI04](risks/asi04-supply-chain.md) | Agentic Supply Chain Vulnerabilities | API Center / APIM as tool registry, ACR, Defender model scanning, tool-manifest pinning | <span class="ae-badge ae-badge--partial">Partial</span> | [Camp 4](../camps/camp-4-supply-chain.md) |
| [ASI05](risks/asi05-unexpected-code-execution.md) | Unexpected Code Execution (RCE) | Container Apps dynamic sessions (Hyper-V, egress disabled), Foundry Code Interpreter | <span class="ae-badge ae-badge--full">Full</span> | [Camp 2](../camps/camp-2-tool-misuse.md) |
| [ASI06](risks/asi06-memory-context-poisoning.md) | Memory & Context Poisoning | Cosmos DB tenant partitioning, AI Search security trimming, Prompt Shields on tool responses | <span class="ae-badge ae-badge--partial">Partial</span> | [Camp 5](../camps/camp-5-memory.md) |
| [ASI07](risks/asi07-inter-agent-communication.md) | Insecure Inter-Agent Communication | Entra-issued agent tokens, APIM `validate-azure-ad-token` for A2A, Private Link | <span class="ae-badge ae-badge--partial">Partial</span> | [Camp 6](../camps/camp-6-multi-agent.md) |
| [ASI08](risks/asi08-cascading-failures.md) | Cascading Failures | APIM backend circuit breaker, `llm-token-limit`, `rate-limit-by-key`, Azure Monitor alerts | <span class="ae-badge ae-badge--partial">Partial</span> | [Camp 6](../camps/camp-6-multi-agent.md) |
| [ASI09](risks/asi09-human-agent-trust.md) | Human-Agent Trust Exploitation | MCP approval requests, Task Adherence, policy-rendered approval UX | <span class="ae-badge ae-badge--new">New guidance</span> | [Camp 7](../camps/camp-7-trust-rogue.md) |
| [ASI10](risks/asi10-rogue-agents.md) | Rogue Agents | Defender for AI Services, Entra ID Protection for agents, blueprint disable (kill switch) | <span class="ae-badge ae-badge--partial">Partial</span> | [Camp 7](../camps/camp-7-trust-rogue.md) |

## From adoption to operation

<div class="ae-strip" markdown>
<div><strong>1 · Decide</strong>Does this need an agent, or a workflow with one LLM step?</div>
<div><strong>2 · Design</strong>Threat-model principals, tools, data and blast radius.</div>
<div><strong>3 · Build</strong>Least-privilege tools, safe execution, guardrails.</div>
<div><strong>4 · Deploy</strong>Agent identity, private networking, gateway in front.</div>
<div><strong>5 · Operate</strong>Logs, Defender alerts, KQL hunting, kill switch drills.</div>
<div><strong>6 · Govern</strong>Inventory, sponsors, access reviews, red-team cadence.</div>
</div>

!!! warning "Start with the minimum safe baseline"
    Before any agent gets production access, it should pass the ten checks in
    the [minimum safe baseline](start/baseline.md). Everything else in this
    guide builds on it.

## How this guide relates to the workshop

| | Workshop (The Expedition) | This guide |
| --- | --- | --- |
| Goal | Understand each risk by exploiting it | Mitigate each risk in production |
| Environment | Local, deterministic Python labs | Azure subscription |
| Output | Intuition and patterns | Architecture, IaC, policies, queries, checklists |
| Read when | Learning, training a team | Designing, building, reviewing |

!!! note "Accuracy and status"
    Azure capabilities change quickly, and several controls referenced here
    are in **preview**. Each page marks preview features. Always confirm
    against Microsoft Learn before production use. This is an independent
    community guide, not official Microsoft or OWASP guidance.
