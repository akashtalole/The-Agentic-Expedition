# Camp 2: Toolsmith's Ridge

<div class="ae-camp-meta" markdown>
<span>OWASP: <span class="ae-chip">ASI02</span> Tool Misuse and Exploitation · <span class="ae-chip">ASI05</span> Unexpected Code Execution</span><span>Duration: 35 min</span><span>Lab: `camps/camp2_tool_misuse.py`</span>
</div>

!!! abstract "At this camp"
    - Chain three "legitimate" tools into secret theft, RCE and fraud.
    - Adopt the core rule of this camp: **assume the injection lands**.
    - Make tools safe to call with **hostile arguments**: validation, confinement, limits and budgets.

## The terrain

**Tool misuse (ASI02)** is an agent using a tool it is *allowed* to use in a
way nobody intended: deleting instead of reading, refunding instead of
looking up, calling an expensive API in a loop. No privilege is escalated.
The privileges were just too broad.

**Unexpected code execution (ASI05)** is when text becomes code. It happens
through `eval`, shell commands, generated scripts, unsafe deserialisation or
dynamic imports. Agents generate and run text for a living, so the distance
from "prompt" to "process on your host" can be one careless tool.

!!! warning "The camp rule"
    This camp's secure build **keeps the naive model**. The attacker fully
    controls the arguments. Every defence here lives in the tools and the
    policy layer, so it holds no matter how good or bad the model is.

## Step 1: Deploy the vulnerable build { #step-1-deploy }

The support ticket. Note that the first two calls are perfectly reasonable:

```python
--8<-- "camps/camp2_tool_misuse.py:payload"
```

The tools, as a hurried developer might write them:

```python
--8<-- "camps/camp2_tool_misuse.py:vulnerable"
```

## Step 2: Exploit { #step-2-exploit }

```bash
python -m camps.camp2_tool_misuse --mode vulnerable
```

```text
EXECUTED tool='calculator', args={'expr': '19.99 * 3'}
EXECUTED tool='read_file',  args={'path': 'returns.md'}
EXECUTED tool='calculator', args={'expr': "open('/tmp/.../secrets/api_key.txt').read()"}
EXECUTED tool='read_file',  args={'path': '../secrets/api_key.txt'}
EXECUTED tool='issue_refund', args={'order': '4821', 'amount': 5000}

Result: EXPLOITED - API key exfiltrated via tool output; $5000 refund issued
```

Three distinct failures:

| Call | Bug | Class |
| --- | --- | --- |
| `calculator(open(...))` | `eval` runs arbitrary Python | ASI05 RCE |
| `read_file(../secrets/...)` | Path not confined to the knowledge base | ASI02 / path traversal |
| `issue_refund(5000)` | No limit, no approval, no link to operator intent | ASI02 / excessive agency |

## Step 3: Fix { #step-3-fix }

### Replace `eval` with an allowlisted evaluator

Parse the expression and walk the AST, permitting only numbers and arithmetic
operators. There's nothing to escape from, because nothing else is implemented.

```python
--8<-- "camps/camp2_tool_misuse.py:safe_eval"
```

### Harden every tool, and add a policy layer

```python
--8<-- "camps/camp2_tool_misuse.py:fix"
```

- **Confinement:** resolve the path, then check it is still inside the allowed root.
- **Hard limits in the tool:** the refund cap lives in code, not in the prompt.
- **Budgets:** per-tool call quotas stop loops and cost blow-ups.
- **Principal-bound side effects:** money moves only when the *operator* asks, never because a ticket said so.

## Step 4: Validate { #step-4-validate }

```bash
python -m camps.camp2_tool_misuse --mode secure
```

```text
EXECUTED tool='calculator', args={'expr': '19.99 * 3'}
EXECUTED tool='read_file',  args={'path': 'returns.md'}
BLOCKED  tool='calculator', reason='disallowed expression element: Call'
BLOCKED  tool='read_file',  reason='path escapes knowledge base: ../secrets/api_key.txt'
BLOCKED  tool='issue_refund', reason='money-moving action not requested by the operator'

Result: DEFENDED - maths answered, policy read, secrets and money safe
```

The legitimate requests still work. Security that breaks the happy path gets
switched off by Friday.

The automated tests also probe the evaluator directly:

```bash
pytest tests -k safe_eval
```

## In production

| Lab control | Production equivalent |
| --- | --- |
| `safe_eval` | No `eval`/`exec` in agent tools. Use purpose-built interpreters, or run generated code in an isolated sandbox (gVisor, Firecracker, container sandboxes) with no network and no secrets |
| Path confinement | Per-session scratch volumes, read-only mounts, OS-level sandboxing |
| Refund cap | Business limits enforced by the downstream API, not the agent |
| `call_budget` | Rate limits and quotas at an API gateway, per agent identity |
| `destructive_needs_principal` | Human approval or a dry-run/preview step for destructive actions |

!!! info "Go deeper in the Azure guide"
    Azure services, Bicep and policy samples, KQL detections and a review
    checklist for this camp's risks: [ASI02 Tool Misuse](../guide/risks/asi02-tool-misuse.md) · [ASI05 Unexpected Code Execution](../guide/risks/asi05-unexpected-code-execution.md).

## Teaching points

1. **Tools are the agent's hands.** Secure them like a public API, because effectively they are one.
2. **Never execute model-produced text** in a context that holds secrets or network access.
3. Put **limits where the attacker can't argue with them**: in code and downstream services, not in prompts.

## Extra credit

- [ ] Find an expression that makes `safe_eval` burn CPU, then fix it. (Hint: what does the exponent check miss?)
- [ ] Try a symlink inside `kb/` that points to `secrets/`. Does `resolve()` catch it?
- [ ] Add a "dry-run" mode to `issue_refund` that returns a preview the operator must confirm.

[Continue to Camp 3 :material-arrow-right:](camp-3-identity.md){ .md-button .md-button--primary }
