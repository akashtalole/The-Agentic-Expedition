# The Risk Map

The route covers all ten entries in the
[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).
Risk names and IDs come from the OWASP GenAI Security Project. The
one-line summaries are this workshop's own and are no substitute for the
official text.

## ASI01 to ASI10 at a glance

| ID | Risk | In one line | Camp | Lab defences | On Azure |
| --- | --- | --- | --- | --- | --- |
| **ASI01** | Agent Goal Hijack | Content the agent reads redirects what it is trying to do. | [Camp 1](camps/camp-1-goal-hijack.md) | Channel separation, intent gate, egress allowlist | [Guide](guide/risks/asi01-agent-goal-hijack.md) |
| **ASI02** | Tool Misuse and Exploitation | Legitimate tools used in unsafe ways, within granted privileges. | [Camp 2](camps/camp-2-tool-misuse.md) | Argument validation, budgets, operator-only side effects | [Guide](guide/risks/asi02-tool-misuse.md) |
| **ASI03** | Identity and Privilege Abuse | Delegation chains and inherited or cached credentials widen access. | [Camp 3](camps/camp-3-identity.md) | Per-agent identity, token exchange, audience and expiry checks | [Guide](guide/risks/asi03-identity-privilege-abuse.md) |
| **ASI04** | Agentic Supply Chain Vulnerabilities | Tools, plugins, MCP servers, prompts or agents are malicious or tampered with. | [Camp 4](camps/camp-4-supply-chain.md) | Lockfile, content-hash pinning, metadata scanning | [Guide](guide/risks/asi04-supply-chain.md) |
| **ASI05** | Unexpected Code Execution (RCE) | Text becomes code through eval, shells, deserialisation or generated scripts. | [Camp 2](camps/camp-2-tool-misuse.md) | AST allowlist instead of `eval`, path confinement | [Guide](guide/risks/asi05-unexpected-code-execution.md) |
| **ASI06** | Memory & Context Poisoning | Stored memories or retrieved context are seeded to steer future behaviour. | [Camp 5](camps/camp-5-memory.md) | Per-principal isolation, provenance, write validation, TTL | [Guide](guide/risks/asi06-memory-context-poisoning.md) |
| **ASI07** | Insecure Inter-Agent Communication | Agent-to-agent messages can be spoofed, replayed or tampered with. | [Camp 6](camps/camp-6-multi-agent.md) | HMAC envelopes, sender allowlist, nonce and timestamp checks | [Guide](guide/risks/asi07-inter-agent-communication.md) |
| **ASI08** | Cascading Failures | One fault propagates and amplifies across agents and tools. | [Camp 6](camps/camp-6-multi-agent.md) | Circuit breaker, blast-radius limits, change approval | [Guide](guide/risks/asi08-cascading-failures.md) |
| **ASI09** | Human-Agent Trust Exploitation | People over-trust the agent and approve what they should not. | [Camp 7](camps/camp-7-trust-rogue.md) | Policy-rendered approval cards with risk and provenance | [Guide](guide/risks/asi09-human-agent-trust.md) |
| **ASI10** | Rogue Agents | An agent deviates from its intended purpose, through compromise or drift. | [Camp 7](camps/camp-7-trust-rogue.md) | Declared behavioural manifest, monitor, kill switch | [Guide](guide/risks/asi10-rogue-agents.md) |

## How the risks chain together

Real incidents rarely involve a single entry. The camps are ordered so each
one adds a layer to the same mental model:

```mermaid
flowchart TB
    subgraph Inputs["What the agent reads"]
        A1["Emails, web pages, docs<br/>(ASI01)"]
        A2["Memory and RAG<br/>(ASI06)"]
        A3["Other agents<br/>(ASI07)"]
        A4["Tool metadata<br/>(ASI04)"]
    end
    subgraph Core["The agent"]
        M["Model plans actions"]
    end
    subgraph Actions["What the agent can do"]
        T["Tools<br/>(ASI02, ASI05)"]
        I["Credentials<br/>(ASI03)"]
        H["Humans it persuades<br/>(ASI09)"]
    end
    Inputs --> M --> Actions
    Actions -- "outputs feed other agents" --> C["Cascades (ASI08)"]
    M -- "drift or compromise" --> R["Rogue behaviour (ASI10)"]
```

## Relationship to the LLM Top 10

The Agentic Top 10 builds on the
[OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/).
Roughly: **LLM01 Prompt Injection** is the *mechanism*, and **ASI01 Goal
Hijack** is what happens when an injected instruction steers a multi-step,
tool-using agent. **LLM06 Excessive Agency** is the precondition that turns
ASI02 and ASI03 from embarrassing into expensive.

## The defence-in-depth stack

Every secure build in the labs combines controls from several layers. If one
layer fails, as the model layer often does, another one holds.

| Layer | Examples in the labs | Holds even if the model is fooled? |
| --- | --- | :---: |
| Model and prompt | `GuardedModel` channel separation, spotlighting | :x: |
| Tool implementation | Safe evaluator, path confinement, refund limits | :white_check_mark: |
| Policy enforcement point | Intent gate, budgets, manifests, circuit breaker | :white_check_mark: |
| Identity | Token exchange, scopes, audience, expiry | :white_check_mark: |
| Supply chain | Lockfile, digest pinning, metadata scan | :white_check_mark: |
| Transport | HMAC envelopes, nonces, sender allowlist | :white_check_mark: |
| Human | Honest approval cards | Partly |
| Observability | Audit log, behavioural monitor, kill switch | :white_check_mark: |
