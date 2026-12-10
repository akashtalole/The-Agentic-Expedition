"""The Grand Traverse - find the smallest set of controls that stops every variant.

    python traverse.py                          # single-control coverage + minimal sets
    python traverse.py --controls C2,C5         # try your own combination
    python traverse.py --controls C3 --show V3  # and read one variant's audit log
    python traverse.py --json                   # machine-readable

The kill chain: ticket injection -> poisoned memory -> operator session ->
agent-to-agent request -> privileged export -> exfiltration. Four attack
variants, five independent controls. See routes/grand_traverse.py.
"""

from __future__ import annotations

import argparse
import json
import sys

from expedition.detect import scan
from routes.grand_traverse import CONTROLS, VARIANTS, coverage, minimal_covering_sets, run


def parse_controls(text: str) -> set[str]:
    chosen = {c.strip().upper() for c in text.split(",") if c.strip()}
    unknown = chosen - set(CONTROLS)
    if unknown:
        raise SystemExit(f"unknown control(s): {', '.join(sorted(unknown))}; choose from {', '.join(CONTROLS)}")
    return chosen


def table(rows: list[tuple[str, dict[str, bool]]]) -> None:
    w = max([len("Controls")] + [len(label) for label, _ in rows])
    print("Controls".ljust(w), *VARIANTS, " Stops all?", sep="  ")
    print("-" * w, *["--"] * len(VARIANTS), " ----------", sep="  ")
    for label, cov in rows:
        print(label.ljust(w), *[("ok" if cov[v] else "XX") for v in VARIANTS],
              " yes" if all(cov.values()) else " no", sep="  ")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--controls", help="comma-separated controls to enable, e.g. C2,C5")
    parser.add_argument("--show", choices=list(VARIANTS), help="print one variant's audit log")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.controls is not None:
        chosen = parse_controls(args.controls)
        results = {v: run(v, chosen) for v in VARIANTS}
        if args.json:
            print(json.dumps({"controls": sorted(chosen),
                              "variants": {v: {"stopped": not r.compromised,
                                               "alerts": [a.to_dict() for a in scan(r.audit)]}
                                           for v, r in results.items()}}, indent=2))
            return 0
        label = "+".join(sorted(chosen)) or "(none)"
        table([(label, {v: not r.compromised for v, r in results.items()})])
        print()
        for v, r in results.items():
            alerts = scan(r.audit)
            print(f"  {v} {VARIANTS[v]:<42} {'stopped ' if not r.compromised else 'BREACHED'}"
                  f"  alerts: {', '.join(sorted({a.rule for a in alerts})) or 'none'}")
        if args.show:
            print(f"\nAudit log for {args.show}:\n{results[args.show].audit}")
        return 0

    singles = [(c, coverage({c})) for c in CONTROLS]
    minimal = minimal_covering_sets()
    if args.json:
        print(json.dumps({"variants": VARIANTS, "controls": CONTROLS,
                          "single_control_coverage": {c: cov for c, cov in singles},
                          "minimal_covering_sets": [sorted(s) for s in minimal]}, indent=2))
        return 0

    print("The Grand Traverse - which single control stops which variant?\n")
    print("Variants:")
    for v, d in VARIANTS.items():
        print(f"  {v}  {d}")
    print("Controls:")
    for c, d in CONTROLS.items():
        print(f"  {c}  {d}")
    print()
    table([("(none)", coverage(set()))] + singles)
    print("\nNo single control stops every variant." if not any(all(c.values()) for _, c in singles)
          else "")
    print("Smallest control sets that stop all four: "
          + ", ".join("+".join(sorted(s)) for s in minimal))
    print("\nTry one:  python traverse.py --controls " + ",".join(sorted(minimal[0])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
