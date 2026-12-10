# Advanced Routes

You reached the summit by the standard route. These five routes go up the
mountain's harder faces. Each one starts from a system that **already has
the defence you built at a camp**, and gets through anyway.

!!! abstract "What makes a route *advanced*"
    - **The camp defence is in place and does its job.** Spotlighting, intent gates, write filters, approvals and per-agent limits all work exactly as taught. The attack goes around them.
    - **Risks chain together.** Most routes cross two OWASP entries, as real incidents do.
    - **The secure build must stay useful.** Every route has a test proving the legitimate work still happens. Blocking everything doesn't count as a pass.

## The routes

| Route | Risks | The camp defence that isn't enough | What finally holds |
| --- | --- | --- | --- |
| [Route 1 · Relay Couloir](route-1-relay-couloir.md) | ASI01 × ASI07 | Spotlighting (Camp 1) | Taint that survives agent hand-offs |
| [Route 2 · Argument Arête](route-2-argument-arete.md) | ASI02 | Intent gate (Camp 1) | Provenance for every argument value |
| [Route 3 · Silent Cornice](route-3-silent-cornice.md) | ASI06 × ASI04 | Memory write filter (Camp 5) | Signed decision knowledge + a hard ceiling in code |
| [Route 4 · Switchback Traverse](route-4-switchback.md) | ASI09 × ASI03 | Honest approval cards (Camp 7) | Approvals bound to the exact call, requester and time |
| [Route 5 · Avalanche Gully](route-5-avalanche-gully.md) | ASI08 × ASI10 | Per-agent limits (Camp 6) | Budgets carried in the task envelope |

## Finish with the Grand Traverse

The [Grand Traverse](grand-traverse.md) is the capstone: one kill chain from
a support ticket to a customer-data export, four attack variants and five
controls you can switch on and off. No single control stops every variant.
Your job is to find the smallest set that does, and decide which set you'd ship.

## Then climb the Watchtower

Prevention is half the job. The [Watchtower](watchtower.md) runs every
camp and route through ten generic detection rules and asks: *if the attack
had worked, would we have seen it?* And when it was blocked, did anyone notice?

## Before you rope up

- Finish the [Summit](../camps/summit.md) first. The routes assume you know the lab framework and each camp's fix.
- Allow **20–30 minutes per route**. They work well as a second-day module or as take-home challenges.
- Each route follows the same rhythm as the camps: *deploy → exploit → fix → validate*.

```bash
cd labs
python -m routes.route1_relay_couloir --mode both
python summit.py                 # camps + routes
python summit.py --camps         # camps only
python watchtower.py             # detection coverage for every scenario
python traverse.py               # the Grand Traverse control matrix
```

!!! tip "Try the route before reading the fix"
    For a harder climb, read only **The terrain** and **Why the camp defence
    isn't enough**, run the vulnerable build, and write your own fix before you
    open Step 3. Your fix passes when the route's tests in `tests/test_camps.py`
    are green, including the tests that check the legitimate work still happens.

## Recurring patterns

Across the five routes, the same four ideas keep turning out to be the
control that holds:

1. **Provenance beats inspection.** Filters look at *what* content says.
   Durable controls track *where* it came from: Routes 1, 2 and 3.
2. **Bind authority to specifics.** An approval or budget that isn't tied to
   the exact action, caller and time can be reused: Routes 4 and 5.
3. **Put limits in code, not in context.** A number the model or the KB can
   change is not a limit: Routes 3 and 5.
4. **Measure the system, not the component.** Every agent can be compliant
   while the fleet is not: Routes 1 and 5.
