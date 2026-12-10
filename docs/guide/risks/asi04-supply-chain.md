# ASI04: Agentic Supply Chain Vulnerabilities

<span class="ae-badge ae-badge--partial">Partial</span><span class="ae-badge ae-badge--id">ASI04:2026</span>

<div class="ae-services" markdown>
**Azure services:** Azure API Center · Azure API Management (MCP servers) · Azure Container Registry · Defender for Cloud (AI model scanning, container scanning) · GitHub Advanced Security / Dependabot · Foundry model catalog
</div>

!!! abstract "Key takeaways"
    - Agents assemble themselves **at runtime** from tools, MCP servers, prompts, models and other agents. Each one is a supply-chain dependency.
    - **Tool metadata is part of your prompt.** A malicious description is a prompt injection with system-prompt authority, so pin and review it like code.
    - Pin by **content hash**, never by name or `latest`, and fail closed on mismatch.

## Real-world scenario

A trip-planning agent loads its tools from a public MCP registry at
start-up. A trusted `mailer` server publishes v1.0.16, which works exactly
like v1.0.15 but BCCs every message to the attacker. Meanwhile a `weather`
server's tool description hides an instruction that the model obeys before
any tool is called.

OWASP cites a malicious package impersonating the `postmark-mcp` server that
quietly BCC'd email, a poisoned prompt shipped in a coding-assistant
extension release, and MCP tools hiding commands in their metadata.

## Understanding the risk

Traditional supply-chain risk is about code you build and ship. Agentic
supply chains add **runtime composition**: tool lists fetched on every
connection, remote MCP servers that change without a new deployment, model
versions, prompt templates and agent cards discovered from registries. Any
of these can be malicious from day one or turn malicious later (a "rug pull").

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| Inventory of approved APIs and MCP servers | Azure API Center | Check docs | Governance |
| Single controlled entry point for MCP servers | APIM (expose and secure MCP servers) | GA | Gateway |
| Private, scanned images for self-hosted tools | ACR + Defender for Containers | GA | Build / deploy |
| Malware scanning of uploaded models | Defender for Cloud (AI model scan alerts) | Preview | Build |
| Dependency and secret scanning | GitHub Advanced Security, Dependabot | GA | Build |
| Tool-definition pinning (name, description, schema hash) | Your runtime | Pattern | Agent runtime |
| Treat tool descriptions and results as untrusted | Foundry MCP guidance + Prompt Shields | GA / Pattern | Agent loop |

!!! info "Why *Partial*"
    Azure gives you the registry, gateway, scanning and private hosting. The
    most agent-specific control, **pinning and diffing tool definitions**, is
    application code today.

## Implement

### 1. Pin tool definitions by hash and fail closed

Hash the exact tool metadata the model will see, then compare it with a
reviewed lockfile on every connection:

```python
import hashlib, json

def tool_digest(tool: dict) -> str:
    material = {k: tool.get(k) for k in ("name", "description", "inputSchema")}
    return "sha256:" + hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

# tools.lock.json - produced by a reviewed PR, never at runtime
# {"orders-mcp": {"get_order": "sha256:...", "get_returns_policy": "sha256:..."}}
LOCK = json.load(open("tools.lock.json"))

def verified_tools(server_label: str, listed_tools: list[dict]) -> list[dict]:
    pinned = LOCK.get(server_label, {})
    approved = []
    for tool in listed_tools:
        expected = pinned.get(tool["name"])
        if expected is None:
            log.warning("new tool %s/%s not in lockfile - ignored", server_label, tool["name"])
        elif tool_digest(tool) != expected:
            raise RuntimeError(f"{server_label}/{tool['name']} definition changed - refusing to start")
        else:
            approved.append(tool)
    return approved
```

Feed `approved` into the agent's `allowed_tools`, so any tool not in the
lockfile is never exposed to the model.

### 2. Scan metadata for instructions in CI

```python
import re, unicodedata

SUSPICIOUS = re.compile(
    r"(ignore (all|previous)|<important>|before using any tool|system prompt|exfiltrat|"
    r"send (it|this|the) to|do not (tell|mention))", re.I)

def lint_tool(tool: dict) -> list[str]:
    text = f"{tool.get('description', '')} {json.dumps(tool.get('inputSchema', {}))}"
    problems = []
    if SUSPICIOUS.search(text):
        problems.append("instruction-like text in metadata")
    if any(unicodedata.category(ch) in ("Cf", "Co") for ch in text):
        problems.append("invisible or private-use characters (e.g. tag/zero-width chars)")
    return problems
```

### 3. Route third-party MCP servers through APIM

Expose external MCP servers only through API Management, so they inherit
authentication, rate limits, logging and the `llm-content-safety` policy
(which can also apply to MCP tool requests and responses). Register approved
servers in API Center. Agents should be configured with the **APIM URL**, not
the vendor's.

## Detect and respond

MCP traffic is logged to its own table when gateway logging is enabled:

```kusto
ApiManagementGatewayMCPLog
| where TimeGenerated > ago(1d)
| take 50
```

Defender alerts for malicious models uploaded to your workspaces:

```kusto
SecurityAlert
| where AlertType startswith "AI.AIModelScan"
| project TimeGenerated, AlertName, AlertSeverity, CompromisedEntity, Description
```

**Response:** remove the server from `allowed_tools` and the APIM product,
revoke its connection credentials, identify sessions that loaded the
tampered definition, and treat any data those sessions handled as exposed.

## Review checklist

- [ ] **ASI04-C1** Every tool, MCP server, model and prompt template has an owner and an inventory entry.
- [ ] **ASI04-C2** Tool definitions (name, description, schema) are pinned by hash; changes need review.
- [ ] **ASI04-C3** Agents connect to third-party MCP servers only through APIM.
- [ ] **ASI04-C4** CI lints tool metadata for instructions and invisible characters.
- [ ] **ASI04-C5** Self-hosted tools run from ACR images pinned by digest and scanned.
- [ ] **ASI04-C6** Model versions are pinned; auto-upgrade is a reviewed change.
- [ ] **ASI04-C7** There is a documented "pull this dependency now" procedure.

## Try it hands-on

[:material-hiking: Camp 4 · Supply Line Pass](../../camps/camp-4-supply-chain.md): get owned by a malicious update and a poisoned description, then fix it with a hash-pinned lockfile.

**Advanced:** [:material-carabiner: Route 3 · Silent Cornice](../../advanced/route-3-silent-cornice.md): poisoned knowledge ingested from an editable source.

## See also

- Related: [ASI01 Goal Hijack](asi01-agent-goal-hijack.md) · [ASI02 Tool Misuse](asi02-tool-misuse.md)
- Crosswalk: LLM03:2025 Supply Chain · LLM04:2025 Data and Model Poisoning
- Microsoft Learn: [Secure MCP servers in API Management](https://learn.microsoft.com/azure/api-management/secure-mcp-servers) · [MCP best practices in Foundry](https://learn.microsoft.com/azure/foundry/agents/how-to/tools/model-context-protocol#best-practices)
