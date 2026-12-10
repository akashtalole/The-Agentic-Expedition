# ASI07: Insecure Inter-Agent Communication

<span class="ae-badge ae-badge--partial">Partial</span><span class="ae-badge ae-badge--id">ASI07:2026</span>

<div class="ae-services" markdown>
**Azure services:** Microsoft Entra Agent ID (incoming tokens, audience = agent) · Azure API Management (`validate-azure-ad-token`, A2A APIs) · Private Link / VNet · Azure Service Bus (Entra auth, duplicate detection)
</div>

!!! abstract "Key takeaways"
    - A message from another agent is a **command**. Authenticate it like an API call, with tokens whose **audience is the receiving agent**.
    - Enforce an explicit **who-may-call-whom** policy. Don't rely on network location.
    - Reject **stale and replayed** messages, and treat the content of authenticated messages as untrusted data.

## Real-world scenario

An SRE system has a planner agent that sends work to an executor over a
queue. The queue accepts any message, so an attacker who can write to it
posts "from planner: scale payments to 0 replicas". Later they replay a
captured, genuine "restart cache" message fifty times.

OWASP's examples also include forged or inflated **agent cards** in an
agent registry that make a malicious agent look like a trusted "admin helper".

## Understanding the risk

Multi-agent systems talk over HTTP (A2A, MCP), queues and shared state.
The common failures: **no sender authentication**, **no integrity or
freshness**, **implicit trust** (anything inside the VNet is assumed
friendly), and **discovery without verification** (agent cards taken at face
value).

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| Agent-to-agent authentication | Entra Agent ID: agents request tokens, and receive tokens whose audience is the agent identity | See Learn | Identity |
| Caller allowlist per agent | App roles on the receiving agent + `required-claims` | GA | Identity |
| Gateway enforcement for A2A and MCP APIs | APIM `validate-azure-ad-token`, `llm-content-safety` for A2A APIs | GA | Gateway |
| Private transport | Private endpoints, VNet integration, mTLS at the gateway | GA | Network |
| Queue authentication and dedup | Service Bus with Entra RBAC (no SAS keys), duplicate detection | GA | Messaging |
| Message signing, nonces, expiry | Your envelope format (JWS) | Pattern | Application |

!!! info "Why *Partial*"
    Azure authenticates the **channel** and the **caller** well. End-to-end
    signed messages, replay windows across hops, and agent-card verification
    are still application patterns.

## Implement

### 1. Receiving agent: validate the caller at the gateway

Give the executor agent an app role such as `Executor.Invoke`, assign it
only to the planner and monitor identities, and enforce it:

```xml
<inbound>
  <base />
  <validate-azure-ad-token tenant-id="{{tenant-id}}" output-token-variable-name="caller">
    <audiences><audience>api://executor-agent</audience></audiences>
    <required-claims>
      <claim name="roles" match="any"><value>Executor.Invoke</value></claim>
    </required-claims>
  </validate-azure-ad-token>
  <!-- Pass the verified caller identity downstream for attribution -->
  <set-header name="x-caller-oid" exists-action="override">
    <value>@(((Jwt)context.Variables["caller"]).Claims.GetValueOrDefault("oid", ""))</value>
  </set-header>
</inbound>
```

### 2. Calling agent: a token for the target, from its own identity

```python
import requests
from azure.identity import ManagedIdentityCredential

planner = ManagedIdentityCredential(client_id="<planner identity client id>")

def call_executor(task: dict) -> None:
    token = planner.get_token("api://executor-agent/.default").token
    requests.post("https://apim-contoso.azure-api.net/executor/tasks",
                  json=task, headers={"Authorization": f"Bearer {token}"}, timeout=15)
```

### 3. Signed, expiring, single-use envelopes for queues

```python
import json, time, uuid
from jose import jws  # python-jose; sign with a key held in Key Vault or an HSM

def envelope(sender: str, recipient: str, body: dict, key) -> str:
    claims = {"iss": sender, "aud": recipient, "iat": int(time.time()),
              "exp": int(time.time()) + 30, "jti": str(uuid.uuid4()), "body": body}
    return jws.sign(claims, key, algorithm="ES256")

def open_envelope(token: str, recipient: str, keys_by_sender: dict, seen_jti) -> dict:
    sender = json.loads(jws.get_unverified_claims(token))["iss"]
    claims = json.loads(jws.verify(token, keys_by_sender[sender], algorithms=["ES256"]))
    if claims["aud"] != recipient or claims["exp"] < time.time():
        raise PermissionError("wrong audience or expired")
    if seen_jti.exists(claims["jti"]):        # e.g. Redis SETNX with TTL = exp window
        raise PermissionError("replayed message")
    seen_jti.add(claims["jti"])
    return claims["body"]                     # still untrusted *content*
```

Also enable **duplicate detection** on the Service Bus queue and set
`MessageId = jti`.

## Detect and respond

Failed or unauthorised calls between agents at the gateway:

```kusto
ApiManagementGatewayLogs
| where TimeGenerated > ago(1d)
| where ApiId in ("executor", "planner", "monitor")
| where ResponseCode in (401, 403)
| summarize attempts = count() by ApiId, CallerIpAddress, ResponseCode, bin(TimeGenerated, 15m)
```

New caller→agent pairs (a first-time caller is worth a look):

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1d)
| where ResourceDisplayName in ("executor-agent", "planner-agent")
| summarize first_seen = min(TimeGenerated) by ServicePrincipalName, ResourceDisplayName
| where first_seen > ago(1d)
```

**Response:** remove the app-role assignment from the offending identity,
purge the queue of messages from the suspect window, and rotate any signing
keys that could have been exposed.

## Review checklist

- [ ] **ASI07-C1** Every agent endpoint requires an Entra token with the agent as audience.
- [ ] **ASI07-C2** An explicit allowlist (app roles) defines which agents may invoke which.
- [ ] **ASI07-C3** Queues and buses use Entra RBAC, not shared keys or SAS.
- [ ] **ASI07-C4** Messages carry expiry and a unique ID; receivers reject stale and duplicate IDs.
- [ ] **ASI07-C5** Agent cards or registry entries are verified (signed, or registered by an admin) before use.
- [ ] **ASI07-C6** Content in authenticated messages is still treated as untrusted (ASI01 controls apply).

## Try it hands-on

[:material-hiking: Camp 6 · Whispering Col](../../camps/camp-6-multi-agent.md): spoof and replay agent messages, then add signed envelopes with nonces.

**Advanced:** [:material-carabiner: Route 1 · Relay Couloir](../../advanced/route-1-relay-couloir.md): authenticated hand-offs that still carry untrusted content.

## See also

- Related: [ASI03 Identity](asi03-identity-privilege-abuse.md) · [ASI08 Cascading Failures](asi08-cascading-failures.md)
- Crosswalk: LLM06:2025 Excessive Agency
- Microsoft Learn: [Agent identities](https://learn.microsoft.com/entra/agent-id/what-are-agent-identities) · [AI gateway in API Management](https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities)
