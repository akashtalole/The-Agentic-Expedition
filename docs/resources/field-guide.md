# Defence Field Guide

A one-page checklist distilled from every camp. Print it, paste it into
design reviews, or turn it into a pull-request template.

## Before an agent gets production access

### Inputs and goals (ASI01, ASI06)
- [ ] Every input source is classified as **principal** (user, operator, system) or **untrusted** (everything else).
- [ ] Untrusted content is delimited or spotlighted and never placed in the system prompt.
- [ ] Side-effecting actions are checked against the principal's stated intent by a policy layer outside the model.
- [ ] Memory and RAG stores are partitioned per tenant and user, record provenance, validate writes, and expire entries.
- [ ] Memory can be snapshotted and rolled back.

### Tools and execution (ASI02, ASI05)
- [ ] Each agent has the **minimum tool set** for its purpose, declared in config.
- [ ] Tools validate arguments as if they came from the internet, because they might have.
- [ ] No `eval`, `exec`, shell interpolation or unsafe deserialisation on model output.
- [ ] Generated code runs in an isolated sandbox with no secrets and no default network.
- [ ] Hard business limits (amounts, counts, targets) are enforced in code or downstream, not in prompts.
- [ ] Per-tool budgets and rate limits exist.
- [ ] Destructive or irreversible tools need preview/dry-run plus approval.

### Identity (ASI03)
- [ ] Each agent has its own non-human identity. Nothing "runs as the user" without a delegation record.
- [ ] Delegation downscopes via token exchange, and scopes never widen.
- [ ] Tokens are audience-bound and short-lived; no static secrets in agent config.
- [ ] Resources enforce scope and audience on every call.
- [ ] Logs capture the full delegation chain.

### Supply chain (ASI04)
- [ ] Tools, MCP servers, plugins, prompts and models come from an approved catalogue.
- [ ] Versions are pinned **by content hash**, including descriptions and schemas.
- [ ] Tool metadata is scanned for instructions before reaching the model, and re-scanned on every update.
- [ ] Unverified components fail closed.

### Multi-agent (ASI07, ASI08)
- [ ] Agent-to-agent messages are authenticated (mTLS or signatures), integrity-protected and replay-protected.
- [ ] An explicit policy states which agent may talk to which.
- [ ] Every automated reaction has a circuit breaker, rate limit or concurrency cap.
- [ ] Cascades page a human instead of retrying forever.

### Humans and oversight (ASI09, ASI10)
- [ ] Approval prompts are generated from the structured action with risk tier and provenance, not from model prose.
- [ ] Critical tiers require stronger approval (step-up, two-person).
- [ ] Approval volume is low enough that people actually read them.
- [ ] Agent behaviour is monitored against its declared manifest and baseline.
- [ ] A kill switch can halt the agent and revoke its credentials, and it has been tested.
- [ ] Audit logs are immutable and out of the agent's reach.

## Defence patterns by layer

| Pattern | Camp | One-liner |
| --- | --- | --- |
| Channel separation | Base, 1, 5 | Read untrusted content; never obey it |
| Intent gate | 1, 2 | Side effects must trace back to a principal |
| Egress allowlist | 1 | Control where data can go |
| Safe interpreter | 2 | Implement only what you allow |
| Path confinement | 2 | Resolve, then check containment |
| Budgets | 2 | Cap calls per tool per task |
| Token exchange | 3 | Delegate down, short-lived, audience-bound |
| Hash pinning | 4 | Trust a digest, not a name |
| Metadata scanning | 4 | Tool descriptions are prompts |
| Provenance labels | 5 | Every memory knows who wrote it |
| Signed envelopes | 6 | Who, intact, fresh, allowed |
| Circuit breaker | 6 | Authentic is not the same as safe |
| Honest approvals | 7 | The actor never writes the permission slip |
| Manifest + kill switch | 7 | Declare, monitor, halt |
