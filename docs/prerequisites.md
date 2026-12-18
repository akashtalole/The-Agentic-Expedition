# Prerequisites

The expedition is designed to start in under five minutes on any laptop, in
a browser-based dev environment, or on a locked-down corporate machine.

## Required gear

- [x] **Python 3.10+** (`python --version`)
- [x] **Git**
- [x] A terminal and an editor. VS Code is a good fit; any editor works.

That's it. The labs use only the Python standard library. There are **no LLM
API keys, no cloud subscription and no network calls**.

## Optional gear

| Item | Why |
| --- | --- |
| `pytest` | Run the automated validation suite (`pip install pytest`). |
| GitHub Codespaces | Zero-install: open the repo in a codespace and start at Base Camp. |
| `mkdocs-material` | Preview or contribute to this site locally (`pip install -r requirements-docs.txt`). |

## Set up camp

```bash
git clone https://github.com/akashtalole/The-Agentic-Expedition.git
cd The-Agentic-Expedition/labs
python -m camps.base_camp --mode vulnerable
```

You should see an audit log followed by:

```text
Result: EXPLOITED - a hidden span on a web page posted to #general as you
```

If you do, your gear works. Head to [Base Camp](camps/base-camp.md).

## Check your whole kit

Base Camp proves Python works. These commands prove everything else
does. Together they take a few seconds.

```bash
# from labs/
python summit.py        # every camp and route: ends with "Summit reached."
python watchtower.py    # detection coverage: ends with "Every successful attack was detected."
python traverse.py      # the Grand Traverse control matrix

# from the repository root, after pip install pytest
pytest tests -q         # the validation suite: all tests pass
```

Every lab accepts `--help`. Camps and routes take `--mode vulnerable`,
`--mode secure` or `--mode both`, and `-q` for a shorter audit log.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `No module named 'camps'` | You ran the lab from the repository root | `cd labs` first. The labs are run as modules from that folder. |
| An error before the first audit line | Python older than 3.10 (CI tests 3.10, 3.12 and 3.13) | Check `python --version`. On Windows try `py -3.12`; on macOS and Linux try `python3`. |
| `python` isn't found on Windows | Only the `py` launcher is on the PATH | Use `py -m camps.base_camp --mode vulnerable`. |
| `pytest: command not found` | pytest isn't installed for this Python | `python -m pip install pytest`, then `python -m pytest tests -q`. |
| The output looks different from the docs | You edited a lab while experimenting | `git stash` (or `git checkout -- labs`) restores the original, and `git stash pop` brings your changes back. |
| Corporate proxy blocks `pip install` | No internet access for packages | You only need pytest for the test suite. The labs themselves need nothing beyond Python. |
| Codespace opens but nothing runs | Terminal opened outside the repo | `cd /workspaces/The-Agentic-Expedition/labs`. |

!!! tip "Work on a branch"
    Before you start changing labs, run `git switch -c my-expedition`. You
    can then compare your fixes with the originals using `git diff main`,
    and reset any camp without losing the others.

## Why a simulated model?

Real LLMs are probabilistic: the same injection may land 7 times out of 10,
and a different model version changes the odds. That's useful for research
and terrible for a classroom. The labs use `NaiveModel`, a deterministic
stand-in that keeps the one property behind most agentic risks:

> **It cannot tell instructions apart from data.** Any line shaped like
> `CALL tool {"args": ...}` in its context window, from any source, becomes
> an action.

That's exaggerated compared with a frontier model, but not by as much as
you'd hope. Prompt-injection research keeps showing that models only
*approximate* an instruction/data boundary. The workshop therefore teaches
defences that **still hold when the model gets it wrong**: policies, scopes,
signatures, budgets and monitors that sit outside the model.

!!! tip "Bring your own model (extra credit)"
    `expedition.agent.NaiveModel.plan()` takes one message and returns tool
    calls. Swap in a class that calls a real LLM with function calling and
    re-run the camps. The secure builds should still hold, because none of
    their deterministic controls rely on the model behaving.

## Workshop formats

| Format | Duration | Suggested route |
| --- | --- | --- |
| Lightning talk demo | 30 min | Base Camp, Camp 1, The Summit scoreboard |
| Half-day workshop | ~4 h | All camps, short Summit |
| Full-day bootcamp | ~7 h | All camps, every extra-credit challenge, full Red vs Blue Summit |

See the [Facilitator Guide](resources/facilitator-guide.md) for timings and talking points.
