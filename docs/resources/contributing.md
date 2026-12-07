# Contributing

New routes up the mountain are welcome: new camps, new attacks, better
defences, translations and fixes.

## Local setup

```bash
git clone https://github.com/akashtalole/The-Agentic-Expedition.git
cd The-Agentic-Expedition
pip install pytest -r requirements-docs.txt

pytest tests            # labs: every vulnerable build exploited, every secure build holds
mkdocs serve            # site at http://127.0.0.1:8000
```

## Anatomy of a camp

A camp is one Python module in `labs/camps/` plus one page in `docs/camps/`.

```text
labs/camps/campN_topic.py
    run(mode) -> Outcome         # mode is "vulnerable" or "secure"
    if __name__ == "__main__":
        camp_main(run)           # gives you --mode and -q for free
```

Rules for a good camp:

1. **Same attack, two builds.** The exploit data must be identical in both modes. Only the defences differ.
2. **Deterministic.** No randomness, network or wall-clock time.
3. **Standard library only.** Anyone with Python can climb.
4. **Prefer controls outside the model.** If your fix is only a better prompt, it is a teaching point, not a fix.
5. **Snippet markers.** Wrap the code the docs quote in named section markers, then embed the section from the page (see below). The docs then cannot drift from the code.
6. **Register it** in `labs/summit.py` and `tests/test_camps.py`.

In the lab module:

```python
# ;--8<-- [start:fix]
def my_defence(call, agent):
    ...
# ;--8<-- [end:fix]
```

In the camp page, inside a fenced `python` block:

```text
;--8<-- "camps/campN_topic.py:fix"
```

When writing markers in a docs page *as text*, as this page does, escape
them with a leading `;` so they are not executed.

## Page template

Each camp page follows the same arc:

1. *At this camp*: three bullet objectives
2. *The terrain*: the risk in plain language
3. *Step 1: Deploy*, *Step 2: Exploit*, *Step 3: Fix*, *Step 4: Validate*
4. *In production*: lab control → real-world equivalent
5. *Teaching points*, then *Extra credit*

## Pull requests

- Keep `python labs/summit.py` green and `mkdocs build --strict` clean.
- Attribute real-world incidents to a public source, and keep OWASP risk names and IDs exactly as published.
- Never include working exploits against real third-party services. All targets stay inside the lab.
