# Glossary

Agent
:   An LLM-driven system that plans and takes actions with tools, on its own or for a user.

Agent identity
:   An Entra identity that represents one agent, so its access can be granted, audited, blocked and reviewed separately from users and other agents.

Agent identity blueprint
:   In Microsoft Entra Agent ID, a template from which agent identities are created. Disabling the blueprint affects every agent created from it.

Approval fatigue
:   When reviewers approve so many requests that they stop reading them, so human-in-the-loop stops being a control.

Blast radius
:   Everything an agent could damage if it were fully compromised: its identity's permissions, its tools and the data it can reach.

Circuit breaker
:   A gateway feature that stops sending requests to a failing backend for a set time, so failures don't cascade.

Direct / indirect prompt injection
:   Instructions placed in the user's own input (direct), or hidden in content the agent reads, such as documents, web pages, emails or tool results (indirect).

Egress control
:   Limits on where an agent or sandbox can send data over the network.

Intent gate
:   A check outside the model that compares each planned tool call with what the user actually asked for.

Kill switch
:   A tested, scripted way to stop an agent immediately: disable its identity, revoke its access and block its traffic.

MCP (Model Context Protocol)
:   An open protocol that lets agents discover and call tools exposed by servers.

On-Behalf-Of (OBO)
:   An OAuth flow that exchanges a token received by a service for a new token for a downstream API, keeping the user's identity.

Provenance
:   A record of where a piece of context came from (who, which source, when, and how trusted).

Prompt Shields
:   An Azure AI Content Safety API that detects user prompt attacks and document (indirect) attacks.

Rug pull
:   A dependency, such as an MCP server or package, that is trustworthy at first and turns malicious after it is adopted.

Security trimming
:   Filtering search or retrieval results so a caller only gets documents they are allowed to see.

Spotlighting
:   Marking untrusted content (with delimiters or encoding) so the model can tell it apart from instructions.

Task Adherence
:   A preview Azure AI Content Safety capability that flags tool calls that don't match the user's intent.

Tool poisoning
:   Hiding instructions in a tool's name, description or schema so the model follows them.
