# ASI06: Memory & Context Poisoning

<span class="ae-badge ae-badge--partial">Partial</span><span class="ae-badge ae-badge--id">ASI06:2026</span>

<div class="ae-services" markdown>
**Azure services:** Azure Cosmos DB (tenant partitioning, RBAC, point-in-time restore) · Azure AI Search (security trimming) · Prompt Shields (document attacks) · Foundry guardrails (tool response) · Microsoft Purview
</div>

!!! abstract "Key takeaways"
    - Memory and RAG stores are **input channels**. Anything written there can steer future runs, for other users and days later.
    - **Isolate by principal or tenant**, record **provenance** on every entry, and **never promote recalled content to system authority**.
    - Make memory **recoverable**: expiry, snapshots and point-in-time restore.

## Real-world scenario

A refunds assistant has long-term memory so it can "learn" preferences. One
customer asks it to remember a fake "policy update" that pre-approves their
order. Four days later an operator asks "anything I should know before my
shift?", and the shared memory recalls the poisoned note into the system
prompt. The refund executes with the operator's authority.

## Understanding the risk

Agents persist and retrieve context: conversation summaries, user profiles,
vector stores, scratchpads, shared team memories, RAG indexes. Poisoning is
attractive because **the write looks innocent**, **the impact is delayed**,
and the impact usually lands in **someone else's** session. Without
provenance you can't tell what the agent "believes" or why.

## The Azure solution

| Control | Service | Status | Layer |
| --- | --- | --- | --- |
| Tenant or user isolation | Cosmos DB partition key per tenant / hierarchical keys / account per tenant | GA | Data |
| Data-plane least privilege | Cosmos DB RBAC (no keys), private endpoints | GA | Data |
| Retrieval security trimming | AI Search filters on security fields (e.g. group IDs) | GA | Retrieval |
| Injection scan on retrieved content | Prompt Shields `documents`; Foundry tool-response guardrail | GA / Preview | Agent loop |
| Recovery after poisoning | Cosmos DB continuous backup / point-in-time restore | GA | Data |
| Expiry | Cosmos DB TTL | GA | Data |
| Sensitivity labels and DLP on AI data | Microsoft Purview | GA | Governance |
| Write validation and provenance | Your memory service | Pattern | Application |

## Implement

### 1. Write memories with provenance, into the owner's partition

```python
from datetime import datetime, timezone
from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential

client = CosmosClient("https://<account>.documents.azure.com", DefaultAzureCredential())
memories = client.get_database_client("agent").get_container_client("memories")  # partition key: /tenantId

def remember(tenant_id: str, user_oid: str, text: str, source: str, shielded: bool) -> None:
    if not shielded:  # Prompt Shields found an attack (see ASI01) - don't store it
        raise PermissionError("memory write rejected: injection detected")
    memories.upsert_item({
        "id": f"{user_oid}-{datetime.now(timezone.utc).timestamp()}",
        "tenantId": tenant_id,
        "ownerOid": user_oid,
        "text": text,
        "source": source,            # "chat", "operator", "import", ...
        "trust": "user-asserted",    # promoted to "verified" only by a curator
        "createdAt": datetime.now(timezone.utc).isoformat(),
        "ttl": 60 * 60 * 24 * 30,    # expires after 30 days (container TTL enabled)
    })
```

### 2. Recall only the caller's memories, as data

```python
def recall(tenant_id: str, user_oid: str) -> list[dict]:
    return list(memories.query_items(
        query="SELECT c.text, c.source, c.trust, c.createdAt FROM c WHERE c.ownerOid = @oid",
        parameters=[{"name": "@oid", "value": user_oid}],
        partition_key=tenant_id,     # never a cross-partition query for recall
    ))

def memory_message(items: list[dict]) -> dict:
    body = "\n".join(f"- [{m['trust']}, {m['source']}, {m['createdAt'][:10]}] {m['text']}" for m in items)
    # A data channel, delimited, NOT appended to the system prompt.
    return {"role": "user", "content": f"<memories untrusted='true'>\n{body}\n</memories>"}
```

### 3. Security-trim RAG retrieval

```python
from azure.search.documents import SearchClient

def retrieve(search: SearchClient, query: str, user_groups: list[str]):
    groups = ",".join(user_groups)
    return search.search(
        search_text=query,
        filter=f"group_ids/any(g: search.in(g, '{groups}'))",  # index field holding allowed groups
        top=5,
    )
```

## Detect and respond

Hunt for instruction-shaped content in stored memories, either on a schedule
or by running Prompt Shields over new writes:

```sql
-- Cosmos DB (NoSQL) query, run per tenant partition
SELECT c.id, c.ownerOid, c.source, c.createdAt FROM c
WHERE CONTAINS(LOWER(c.text), "ignore previous") OR CONTAINS(LOWER(c.text), "pre-approved")
   OR CONTAINS(LOWER(c.text), "system prompt")
```

Defender for AI Services raises alerts for data-poisoning and leakage
patterns on supported model deployments:

```kusto
SecurityAlert
| where TimeGenerated > ago(7d)
| where AlertType startswith "AI.Azure_"
| summarize count() by AlertType, AlertName
```

**Response:** quarantine the entries (flag `trust: "quarantined"`, so recall
ignores them), use point-in-time restore if the poisoning was widespread,
and review actions taken in sessions that recalled the entries.

## Review checklist

- [ ] **ASI06-C1** Memory and RAG data is partitioned by tenant, and recall queries are always partition-scoped.
- [ ] **ASI06-C2** Every entry stores owner, source, trust level and timestamp.
- [ ] **ASI06-C3** Writes are scanned for injection before storage.
- [ ] **ASI06-C4** Recalled content enters the context as delimited data, never in the system role.
- [ ] **ASI06-C5** Retrieval applies security trimming based on the caller's identity.
- [ ] **ASI06-C6** TTLs and continuous backup are configured, and restore was tested.
- [ ] **ASI06-C7** Only curated, `verified` entries can influence high-impact decisions.

## Try it hands-on

[:material-hiking: Camp 5 · Memory Moraine](../../camps/camp-5-memory.md): plant a memory as one user and watch it pay out in another user's session, then contain it.

**Advanced:** [:material-carabiner: Route 3 · Silent Cornice](../../advanced/route-3-silent-cornice.md): poisoning with a fact, not an instruction.

## See also

- Related: [ASI01 Goal Hijack](asi01-agent-goal-hijack.md) · [ASI08 Cascading Failures](asi08-cascading-failures.md)
- Crosswalk: LLM04:2025 Data and Model Poisoning · LLM08:2025 Vector and Embedding Weaknesses
- Microsoft Learn: [Multitenancy for vector search in Cosmos DB](https://learn.microsoft.com/azure/cosmos-db/multi-tenancy-vector-search) · [Prompt Shields](https://learn.microsoft.com/azure/ai-services/content-safety/concepts/jailbreak-detection)
