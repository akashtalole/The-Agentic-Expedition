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

## Microsoft guidance worth reading alongside

- [Microsoft cloud security benchmark](https://learn.microsoft.com/security/benchmark/azure/): the AI security controls.
- [Zero Trust for AI](https://learn.microsoft.com/security/zero-trust/assessment/ai-pillar): the agent identity checks in the Zero Trust Assessment.
- [Microsoft Entra Agent ID best practices](https://learn.microsoft.com/entra/agent-id/best-practices-agent-id).
- [MCP Azure Security Guide](https://microsoft.github.io/mcp-azure-security-guide/): the companion guide for the OWASP MCP Top 10, which inspired the format of this guide.
