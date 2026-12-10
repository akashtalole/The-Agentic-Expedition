# The Agentic Expedition

**A hands-on, break-it-then-fix-it workshop for securing agentic AI, mapped to the
[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).**

📖 **Workshop site:** https://akashtalole.github.io/The-Agentic-Expedition/

> *The mountain doesn't negotiate. Assume the injection lands, and make sure nothing falls.*

Agents read, plan, remember, delegate and act. Each of those is a way up the
mountain for an attacker. Climb eight camps: at each one, exploit a
deliberately vulnerable agent, then fix it with defences you can prove work.

## The route

| Camp | Name | OWASP | You will... |
| --- | --- | --- | --- |
| Base Camp | Reading the Mountain | — | Learn the agent loop and land your first exploit |
| 1 | Goal Hijack Glacier | ASI01 | Stop a zero-click email injection with channel separation, an intent gate and egress control |
| 2 | Toolsmith's Ridge | ASI02, ASI05 | Turn `eval`, path traversal and unlimited refunds into safe tools |
| 3 | Identity Icefall | ASI03 | Replace inherited tokens with scoped, short-lived token exchange |
| 4 | Supply Line Pass | ASI04 | Defeat a malicious update and tool poisoning with a hash-pinned lockfile |
| 5 | Memory Moraine | ASI06 | Contain cross-user memory poisoning with isolation and provenance |
| 6 | Whispering Col | ASI07, ASI08 | Sign agent messages and stop a restart storm with a circuit breaker |
| 7 | Observation Peak | ASI09, ASI10 | Build honest approval cards and a kill switch for rogue agents |
| Summit | Red vs Blue | All | Attack the secure builds, then harden them |

All ten ASI risks are covered.

### Advanced Routes and the Watchtower

Five harder, multi-stage scenarios that get past a camp's defence (`labs/routes/`):

| Route | Name | OWASP | The lesson |
| --- | --- | --- | --- |
| 1 | Relay Couloir | ASI01 × ASI07 | Directives laundered through a trusted agent hand-off; fix with taint that survives hops |
| 2 | Argument Arête | ASI02 | Right tool, attacker's argument; fix with provenance for every argument value |
| 3 | Silent Cornice | ASI06 × ASI04 | Poisoning with a number, not an instruction; fix with signed knowledge and a hard ceiling |
| 4 | Switchback Traverse | ASI09 × ASI03 | An honest approval reused and replayed; fix by binding approvals to the exact call |
| 5 | Avalanche Gully | ASI08 × ASI10 | Per-agent limits can't bound a delegating fleet; fix with budgets in the task envelope |

The **Watchtower** (`labs/watchtower.py`) is a blue-team detection lab: ten generic rules
scan every scenario's audit log and print a coverage matrix. CI fails if any successful
attack goes undetected.

```bash
cd labs
python summit.py           # did every defence hold?
python watchtower.py       # would we have seen every attack?
python summit.py --json    # machine-readable output (also: watchtower.py --json)
```

The **Grand Traverse** (`labs/traverse.py`) is the capstone: one kill chain across two agents,
four attack variants and five controls you can switch on and off. No single control stops
every variant; find the smallest set that does.

```bash
python traverse.py                      # coverage matrix + minimal control sets
python traverse.py --controls C2,C4     # try your own combination
```

On the site, the **Agent Threat Modeler** turns a short description of your agent into a
ranked OWASP ASI risk profile with links to the relevant camps, routes and guide pages.
Checklists (review checklists, extra credit) can be ticked off. Both keep their data in
your browser only.

## Every camp: vulnerable → exploit → fix → validate

```bash
git clone https://github.com/akashtalole/The-Agentic-Expedition.git
cd The-Agentic-Expedition/labs

python -m camps.camp1_goal_hijack --mode vulnerable   # watch it break
python -m camps.camp1_goal_hijack --mode secure       # watch it hold
python summit.py                                      # the whole mountain
```

- **Pure Python 3.10+, standard library only.** No LLM API keys, no cloud account.
- **Deterministic.** A simulated model that can't tell instructions from data makes every exploit reproducible.
- **Defences outside the model.** Policies, scopes, signatures, budgets and monitors that hold even when the model is fooled.

## Azure Security Guide

The site also includes **Agentic AI Security Guidance for Azure** (`docs/guide/`):
a companion reference in the style of the
[MCP Azure Security Guide](https://microsoft.github.io/mcp-azure-security-guide/).
For each OWASP ASI risk it gives Azure controls, Bicep, API Management policy
and Python samples, KQL detections and a review checklist, all linked back to
the matching camp.

## Repository layout

```text
labs/
  expedition/     # ~200-line agent runtime: model, loop, tools, policies, audit log
                  # (+ detect.py: Watchtower detection rules)
  camps/          # one module per camp, each with vulnerable and secure builds
  routes/         # Advanced Routes: multi-stage attacks past a camp defence
  summit.py       # scoreboard: runs every camp and route in both modes
  watchtower.py   # detection coverage: generic rules over every audit log
  traverse.py     # Grand Traverse: kill chain x control coverage matrix
tests/            # CI: every vulnerable build exploited, every secure build holds
docs/             # MkDocs Material site (published to GitHub Pages)
  guide/          # Agentic AI Security Guidance for Azure (ASI01-ASI10)
mkdocs.yml
```

## Run the site locally

```bash
pip install -r requirements-docs.txt
mkdocs serve
```

Code shown on the site is embedded straight from `labs/` using snippet
markers, so the docs can't drift from the labs.

## Contributing

New camps, attacks and defences are welcome. See
[Contributing](https://akashtalole.github.io/The-Agentic-Expedition/resources/contributing/).

## Credits

- Format inspired by [Sherpa: MCP Security Summit Workshop](https://github.com/Azure-Samples/sherpa).
- Risk taxonomy: [OWASP GenAI Security Project, Agentic Security Initiative](https://genai.owasp.org/initiatives/agentic-security-initiative/).

This is an independent community workshop, not an official OWASP project.
Licensed under the [MIT License](LICENSE).
