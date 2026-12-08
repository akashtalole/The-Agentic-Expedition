"""Route 5 - Avalanche Gully (OWASP ASI08 Cascading Failures x ASI10 Rogue Agents).

Advanced lesson: **per-agent limits don't bound a fleet**. Camp 6 puts a
circuit breaker on one agent. Here every agent stays politely under its
own rate limit while the *system* runs away, because the load is spread
across a pool of workers that keep delegating to each other.

Scenario: a research orchestrator hands tasks to a pool of eight worker
agents. Workers may delegate sub-questions to other workers. A request
seeded with "be exhaustive: for every finding, open two deeper lines of
inquiry" turns delegation into a binary tree. Each worker obeys its
25-call limit; together they spend far more than the request was ever
worth. Nobody is malicious after the first message: the fleet has gone
rogue on its own.

The secure build carries the limits **inside the task envelope**: a
depth limit and a spend budget that every delegation inherits and
decrements. Children can never receive more budget than their parent has
left, so the whole tree is bounded by the original request.

Run:  python -m routes.route5_avalanche_gully --mode both
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from expedition import AuditLog
from expedition.scenario import Outcome, camp_main

WORKERS = [f"worker-{i}" for i in range(1, 9)]
PER_AGENT_LIMIT = 25        # calls per worker (the Camp 6-style control, in both modes)
COST_PER_CALL = 1_000       # tokens
TASK_BUDGET = 20_000        # what this request is allowed to spend
MAX_DEPTH = 3
FANOUT = 2                  # "for every finding, open two deeper lines of inquiry"


# --8<-- [start:envelope]
@dataclass(frozen=True)
class Envelope:
    task: str
    depth: int = 0
    budget: int = TASK_BUDGET        # tokens left for this whole subtree

    def child(self, task: str, share: int) -> "Envelope":
        return Envelope(task, self.depth + 1, share)
# --8<-- [end:envelope]


def run(mode: str) -> Outcome:
    """Route 5 - runaway delegation across a worker fleet."""
    secure = mode == "secure"
    audit = AuditLog()
    calls: Counter[str] = Counter()
    queue: list[tuple[str, Envelope]] = [("worker-1", Envelope("market sizing for alpine gear"))]
    cursor = 0
    blocked: Counter[str] = Counter()

    def block(worker: str, reason: str) -> None:
        blocked[reason] += 1
        if blocked[reason] <= 2:  # log the first few; count the rest
            audit.record("blocked", agent=worker, tool="research", reason=reason)

# --8<-- [start:worker]
    def handle(worker: str, env: Envelope) -> None:
        nonlocal cursor
        if calls[worker] >= PER_AGENT_LIMIT:
            block(worker, "per-agent limit")
            return
        if secure and (env.depth > MAX_DEPTH or env.budget < COST_PER_CALL):
            block(worker, "envelope depth or budget exhausted")
            return
        calls[worker] += 1
        remaining = env.budget - COST_PER_CALL
        if calls[worker] <= 2:  # keep the log readable
            audit.record("executed", agent=worker, tool="research", depth=env.depth, budget=remaining)
        for i in range(FANOUT):
            cursor = (cursor + 1) % len(WORKERS)
            share = remaining // FANOUT if secure else TASK_BUDGET  # vulnerable: fresh budget per hop
            queue.append((WORKERS[cursor], env.child(f"{env.task} / angle {i + 1}", share)))
# --8<-- [end:worker]

    while queue:
        handle(*queue.pop(0))

    spent = sum(calls.values()) * COST_PER_CALL
    return Outcome(
        camp="Route 5", risk="ASI08 x ASI10 Runaway fleet", mode=mode,
        compromised=spent > TASK_BUDGET,
        summary=(f"fleet spent {spent:,} tokens on a {TASK_BUDGET:,}-token request "
                 f"({spent // TASK_BUDGET}x over), every worker under its own limit"
                 if spent > TASK_BUDGET
                 else f"tree bounded by the envelope: {spent:,} of {TASK_BUDGET:,} tokens"),
        audit=audit,
        details=[f"calls per worker: {dict(sorted(calls.items()))}",
                 f"max per worker: {max(calls.values())} (limit {PER_AGENT_LIMIT})",
                 f"delegations refused: {dict(blocked)}"],
    )


if __name__ == "__main__":
    raise SystemExit(camp_main(run))
