# Glossary

A2A (Agent-to-Agent)
:   Communication in which one agent delegates a task to, or receives a result from, another agent. Each message crosses a trust boundary and needs authentication like any other API call.

Agent
:   An LLM-driven system that plans and takes actions with tools, on its own or for a user.

Agent identity
:   An Entra identity that represents one agent, so its access can be granted, audited, blocked and reviewed separately from users and other agents.

Agent identity blueprint
:   In Microsoft Entra Agent ID, a template from which agent identities are created. Disabling the blueprint affects every agent created from it.

AI gateway
:   An API gateway, such as Azure API Management, placed in front of model and tool endpoints to apply authentication, quotas, content safety and logging in one place.

Approval binding
:   Tying a human approval to the exact tool call, arguments, requester and time it was given for, so it can't be replayed or reused for a different action.

Approval fatigue
:   When reviewers approve so many requests that they stop reading them, so human-in-the-loop stops being a control.

Blast radius
:   Everything an agent could damage if it were fully compromised: its identity's permissions, its tools and the data it can reach.

Circuit breaker
:   A gateway feature that stops sending requests to a failing backend for a set time, so failures don't cascade.

Confused deputy
:   A component with legitimate authority that is tricked into using it for someone who lacks that authority. An agent following an injected instruction with its own permissions is a confused deputy.

Denial of wallet
:   An attack, or an accident, that runs up model, tool or cloud costs, for example by trapping an agent in a loop.

Direct / indirect prompt injection
:   Instructions placed in the user's own input (direct), or hidden in content the agent reads, such as documents, web pages, emails or tool results (indirect).

Dynamic sessions
:   Azure Container Apps sandboxes, isolated with Hyper-V, for running generated code. Each session can have outbound network access disabled.

Egress control
:   Limits on where an agent or sandbox can send data over the network.

Guardrail
:   A check applied at a fixed point in the agent loop (user input, tool call, tool response or output) that can block or flag content.

Human-in-the-loop (HITL)
:   A design where a person must approve certain agent actions before they run. It only works if the runtime enforces it and the person sees what will really happen.

Intent gate
:   A check outside the model that compares each planned tool call with what the user actually asked for.

Kill chain
:   The sequence of steps an attack takes from entry to impact. Breaking any link stops the attack, which is why controls at different stages can each be enough.

Kill switch
:   A tested, scripted way to stop an agent immediately: disable its identity, revoke its access and block its traffic.

Least agency
:   Giving an agent only the autonomy, tools and permissions its task needs: the agentic version of least privilege.

Managed identity
:   An Entra identity that Azure manages for a resource, so code can get tokens without storing secrets. User-assigned managed identities can be given to one agent each.

MCP (Model Context Protocol)
:   An open protocol that lets agents discover and call tools exposed by servers.

Minimal covering set
:   The smallest combination of controls that stops every known variant of an attack. The Grand Traverse asks you to find them.

On-Behalf-Of (OBO)
:   An OAuth flow that exchanges a token received by a service for a new token for a downstream API, keeping the user's identity.

Private endpoint
:   A network interface that gives an Azure service a private IP address in your virtual network, so it can be reached without public internet access.

Prompt Shields
:   An Azure AI Content Safety API that detects user prompt attacks and document (indirect) attacks.

Provenance
:   A record of where a piece of context came from (who, which source, when, and how trusted).

RAG (Retrieval-Augmented Generation)
:   Adding documents retrieved from a search index to the model's context before it answers. Retrieved text is untrusted content.

Replay
:   Reusing a captured token, approval or message to repeat an action that was only authorised once.

Rug pull
:   A dependency, such as an MCP server or package, that is trustworthy at first and turns malicious after it is adopted.

Security trimming
:   Filtering search or retrieval results so a caller only gets documents they are allowed to see.

Spotlighting
:   Marking untrusted content (with delimiters or encoding) so the model can tell it apart from instructions.

Taint
:   A label carried by data that came from an untrusted source, and by anything derived from it, so later steps can refuse to act on it.

Task Adherence
:   A preview Azure AI Content Safety capability that flags tool calls that don't match the user's intent.

Task envelope
:   Metadata that travels with a delegated task: the original user, the remaining budget, the taint and the approval state. It keeps limits from resetting at each hand-off.

Tool allowlist
:   The explicit list of tools an agent may call. Anything not on the list is denied.

Tool poisoning
:   Hiding instructions in a tool's name, description or schema so the model follows them.

