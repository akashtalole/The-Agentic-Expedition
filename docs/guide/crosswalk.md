# Crosswalk

How each agentic risk maps to the OWASP Top 10 for LLM Applications (2025),
to this site's hands-on camps, and to the baseline controls in this guide.
The LLM mappings are this guide's own reading, not an official OWASP mapping.

| Agentic risk | Related LLM Top 10 (2025) | Workshop camp | Baseline controls |
| --- | --- | --- | --- |
| [ASI01 Agent Goal Hijack](risks/asi01-agent-goal-hijack.md) | LLM01 Prompt Injection | [Camp 1](../camps/camp-1-goal-hijack.md) | B5, B7, B9 |
| [ASI02 Tool Misuse & Exploitation](risks/asi02-tool-misuse.md) | LLM06 Excessive Agency | [Camp 2](../camps/camp-2-tool-misuse.md) | B3, B4, B7, B8 |
| [ASI03 Identity & Privilege Abuse](risks/asi03-identity-privilege-abuse.md) | LLM06 Excessive Agency, LLM02 Sensitive Information Disclosure | [Camp 3](../camps/camp-3-identity.md) | B1, B2 |
| [ASI04 Agentic Supply Chain](risks/asi04-supply-chain.md) | LLM03 Supply Chain, LLM04 Data and Model Poisoning | [Camp 4](../camps/camp-4-supply-chain.md) | B3, B7 |
| [ASI05 Unexpected Code Execution](risks/asi05-unexpected-code-execution.md) | LLM05 Improper Output Handling | [Camp 2](../camps/camp-2-tool-misuse.md) | B6 |
| [ASI06 Memory & Context Poisoning](risks/asi06-memory-context-poisoning.md) | LLM04 Data and Model Poisoning, LLM08 Vector and Embedding Weaknesses | [Camp 5](../camps/camp-5-memory.md) | B5, B9 |
| [ASI07 Insecure Inter-Agent Communication](risks/asi07-inter-agent-communication.md) | LLM06 Excessive Agency | [Camp 6](../camps/camp-6-multi-agent.md) | B1, B7 |
| [ASI08 Cascading Failures](risks/asi08-cascading-failures.md) | LLM10 Unbounded Consumption | [Camp 6](../camps/camp-6-multi-agent.md) | B8, B10 |
| [ASI09 Human-Agent Trust Exploitation](risks/asi09-human-agent-trust.md) | LLM09 Misinformation | [Camp 7](../camps/camp-7-trust-rogue.md) | B4, B9 |
| [ASI10 Rogue Agents](risks/asi10-rogue-agents.md) | LLM06 Excessive Agency | [Camp 7](../camps/camp-7-trust-rogue.md) | B1, B9, B10 |

Baseline control IDs refer to the [Secure Agent Baseline](start/baseline.md).

## Hands-on coverage

Where each risk is exercised across the whole workshop: the camp that
introduces it, the advanced route that attacks the camp's defence, whether
it's part of the Grand Traverse kill chain, and which Watchtower rules
should fire when it happens.

| Risk | Camp | Advanced route | Grand Traverse | Watchtower rules |
| --- | --- | --- | --- | --- |
| ASI01 | [Camp 1](../camps/camp-1-goal-hijack.md) | [Route 1](../advanced/route-1-relay-couloir.md) | Stage 1, the ticket | W1, W2, W9 |
| ASI02 | [Camp 2](../camps/camp-2-tool-misuse.md) | [Route 2](../advanced/route-2-argument-arete.md) | | W2, W3 |
| ASI03 | [Camp 3](../camps/camp-3-identity.md) | [Route 4](../advanced/route-4-switchback.md) | Stage 4, the export | W4, W5 |
| ASI04 | [Camp 4](../camps/camp-4-supply-chain.md) | [Route 3](../advanced/route-3-silent-cornice.md) | | W10 |
| ASI05 | [Camp 2](../camps/camp-2-tool-misuse.md) | | | None yet. Add one as a [Watchtower exercise](../advanced/watchtower.md#exercises) |
| ASI06 | [Camp 5](../camps/camp-5-memory.md) | [Route 3](../advanced/route-3-silent-cornice.md) | Stage 2, memory | W9 |
| ASI07 | [Camp 6](../camps/camp-6-multi-agent.md) | [Route 1](../advanced/route-1-relay-couloir.md) | Stage 3, the hand-off | W10 |
| ASI08 | [Camp 6](../camps/camp-6-multi-agent.md) | [Route 5](../advanced/route-5-avalanche-gully.md) | | W6, W7 |
| ASI09 | [Camp 7](../camps/camp-7-trust-rogue.md) | [Route 4](../advanced/route-4-switchback.md) | | W4 |
| ASI10 | [Camp 7](../camps/camp-7-trust-rogue.md) | [Route 5](../advanced/route-5-avalanche-gully.md) | | W5, W7 |

The rule-to-risk mapping comes from each rule's definition in
`labs/expedition/detect.py`. W8 (repeated denials) isn't tied to one risk: it fires on any attacker who
keeps probing after being blocked. See the [Watchtower](../advanced/watchtower.md)
for each rule's logic.

## By baseline control

The same mapping read the other way: which risks each
[baseline control](start/baseline.md) reduces. Use it to explain an
exception, for example "skipping B4 leaves ASI02 and ASI09 open".

| Control | Risks it reduces |
| --- | --- |
| B1 One identity per agent | ASI03, ASI07, ASI10 |
| B2 No secrets in code, prompts or config | ASI03 |
| B3 Tool allowlist per agent | ASI02, ASI04 |
| B4 Human approval for irreversible tools | ASI02, ASI09 |
| B5 Untrusted content scanned and spotlighted | ASI01, ASI06 |
| B6 Generated code only in a sandbox | ASI05 |
| B7 One gateway for model and tool traffic | ASI01, ASI02, ASI04, ASI07, ASI08 |
| B8 Token and request budgets | ASI02, ASI08 |
| B9 Prompts, tool calls and approvals logged | All, as evidence; the main detective control for ASI01, ASI06, ASI09 and ASI10 |
| B10 A tested kill switch | ASI08, ASI10 |

## How to use the crosswalk

- **In a design review:** start from the agent's capabilities in the [Threat Modeler](../resources/threat-modeler.md), take the high risks, and check their baseline controls are in the design.
- **In an audit:** map each finding to an ASI ID and a control, so findings across teams can be counted and compared.
- **After an incident:** find the risk, then ask which of its controls was missing, misconfigured or bypassed, and which Watchtower-style rule should have fired.
- **For training:** assign the camp and route for each high risk in your own agent's profile.

## Microsoft guidance worth reading alongside

- [Microsoft cloud security benchmark](https://learn.microsoft.com/security/benchmark/azure/): the AI security controls.
- [Zero Trust for AI](https://learn.microsoft.com/security/zero-trust/assessment/ai-pillar): the agent identity checks in the Zero Trust Assessment.
- [Microsoft Entra Agent ID best practices](https://learn.microsoft.com/entra/agent-id/best-practices-agent-id).
- [MCP Azure Security Guide](https://microsoft.github.io/mcp-azure-security-guide/): the companion guide for the OWASP MCP Top 10, which inspired the format of this guide.
