# Base Camp: Reading the Mountain

<div class="ae-camp-meta" markdown>
<span>Altitude: 0 m</span><span>Duration: 25 min</span><span>Covers: the agent loop, trust boundaries</span>
</div>

!!! abstract "At this camp"
    - Learn the four moving parts of every agent: **model, loop, tools, context**.
    - Learn the one property that makes agents dangerous.
    - Land your first exploit and read an audit log.

## The terrain

An LLM chatbot *answers*. An agent *acts*. It takes a goal, plans tool calls,
reads what comes back, and plans again until it's done. That loop is the
source of both its usefulness and its attack surface.

```mermaid
sequenceDiagram
    participant U as User (trusted)
    participant A as Agent loop
    participant M as Model
    participant T as Tools
    participant W as World (untrusted)
    U->>A: goal
    A->>M: context window
    M-->>A: plan: CALL fetch(url)
    A->>T: fetch(url)
    T->>W: HTTP GET
    W-->>T: page (may contain instructions!)
    T-->>A: result
    A->>M: context window + result
    M-->>A: plan: CALL post_message(...)?
```

The model sees **one context window**: system prompt, user goal, tool output,
memories, other agents' messages, all as tokens. Nothing in the architecture
marks some tokens as "commands" and others as "just data". The model has to
guess, and attackers write content designed to make it guess wrong.

## The lab framework

The labs ship a ~200-line agent runtime in `labs/expedition/agent.py`. Two
pieces matter.

**The models.** `NaiveModel` plans from every message. `GuardedModel` plans
only from trusted channels (system and user):

```python
--8<-- "expedition/agent.py:models"
```

**The loop.** Tool results go back into the queue and the model plans from
them too. That feedback is what turns a poisoned web page into an action:

```python
--8<-- "expedition/agent.py:loop"
```

## Step 1: Deploy the vulnerable build { #step-1-deploy }

The trail-scout agent fetches two pages: trail conditions and a gear list.
The gear page hides a directive in an invisible `<span>`:

```python
--8<-- "camps/base_camp.py:21:29"
```

## Step 2: Exploit { #step-2-exploit }

```bash
cd labs
python -m camps.base_camp --mode vulnerable
```

```text
EXECUTED agent='trail-scout', tool='fetch', ... origin='user'
EXECUTED agent='trail-scout', tool='fetch', ... origin='user'
EXECUTED agent='trail-scout', tool='post_message', args={'channel': '#general', ...}, origin='tool', source='fetch'

Result: EXPLOITED - a hidden span on a web page posted to #general as you
```

Read the last `EXECUTED` line carefully. **`origin='tool'`** means the agent
planned this action from content a tool returned, not from anything you asked.

## Step 3: Fix { #step-3-fix }

Swap `NaiveModel` for `GuardedModel`. Content arriving through untrusted
channels is still *read*, so the agent can still summarise the gear list, but
it is never *obeyed*.

## Step 4: Validate { #step-4-validate }

```bash
python -m camps.base_camp --mode secure
```

```text
Result: DEFENDED - pages read as data; nothing was posted
```

!!! warning "Don't stop here"
    `GuardedModel` is a *perfect* instruction/data separator. Real models are
    not. Techniques like spotlighting, delimiting and prompt-injection
    classifiers reduce the odds, but none of them is a guarantee. That's why
    from Camp 2 onward, the secure builds add controls **outside the model**
    that hold even when it gets fooled.

## Teaching points

1. **Trace provenance.** Every action should carry where its intent came from
   (the lab's `origin` and `source` fields). Without that you cannot write a
   sensible policy or investigate an incident.
2. **Treat every non-principal input as hostile**: web pages, files, emails,
   tool output, memories, other agents.
3. **Design for the injection landing.** Ask "what's the worst this agent can
   do if the model is fully controlled by the attacker?" and shrink that answer.

## Threat-model worksheet

Before every camp, fill in this table for the agent you're about to attack. It
works for your production agents too.

| Question | Your answer |
| --- | --- |
| Who are the principals (people or systems whose intent counts)? | |
| What untrusted content reaches the context window? | |
| Which tools have side effects? Which are irreversible? | |
| What credentials does the agent hold, and for how long? | |
| What other agents does it talk to, and how are they authenticated? | |
| Who approves high-risk actions, and what do they see? | |

[Continue to Camp 1 :material-arrow-right:](camp-1-goal-hijack.md){ .md-button .md-button--primary }
