"""Watchtower - would your SOC have seen it? Detection coverage for every scenario.

    python watchtower.py               # coverage matrix: rules x scenarios
    python watchtower.py --alerts      # plus every alert's evidence
    python watchtower.py --only "Route 4"
    python watchtower.py --json        # machine-readable, for dashboards and CI

Each camp and route is run in both modes and its audit log is scanned with
the generic rules in ``expedition/detect.py``. None of the rules knows which
scenario it is looking at.

* **Vulnerable mode** asks: *the attack succeeded - would we have noticed?*
* **Secure mode** asks: *the attack failed - do we still see that it was tried?*

The run fails (exit 1) if any successful attack goes undetected, so a new
camp or route can't ship without a detection story.
"""

from __future__ import annotations

import argparse
import json
import sys

from expedition.detect import RULES, scan
from summit import CAMPS, ROUTES


def collect(only: str | None = None) -> list[dict]:
    results = []
    for mod in CAMPS + ROUTES:
        vuln, sec = mod.run("vulnerable"), mod.run("secure")
        if only and only.lower() not in vuln.camp.lower():
            continue
        results.append({
            "scenario": vuln.camp,
            "risk": vuln.risk,
            "vulnerable": {"compromised": vuln.compromised,
                           "alerts": [a.to_dict() for a in scan(vuln.audit)]},
            "secure": {"compromised": sec.compromised,
                       "alerts": [a.to_dict() for a in scan(sec.audit)]},
        })
    return results


def matrix(results: list[dict], show_alerts: bool) -> bool:
    ids = [r.id for r in RULES]
    name_w = max(len(r["scenario"]) for r in results)
    print("Vulnerable mode: alerts per rule (the attack succeeded - did we see it?)\n")
    print("Scenario".ljust(name_w), *[i.center(3) for i in ids], " Detected  Secure-mode alerts", sep="  ")
    print("-" * name_w, *["---"] * len(ids), " --------  ------------------", sep="  ")
    missed = []
    for r in results:
        hits = [sum(a["rule"] == i for a in r["vulnerable"]["alerts"]) for i in ids]
        detected = any(hits) or not r["vulnerable"]["compromised"]
        if not detected:
            missed.append(r["scenario"])
        cells = [(str(h) if h else ".").center(3) for h in hits]  # noqa: E501
        sec_alerts = len(r["secure"]["alerts"])
        print(r["scenario"].ljust(name_w), *cells,
              (" yes" if any(hits) else " NO").ljust(9),
              f" {sec_alerts} (attempt visible)" if sec_alerts else " 0 (silent)", sep="  ")
        if show_alerts:
            for mode in ("vulnerable", "secure"):
                for a in r[mode]["alerts"]:
                    print(f"    [{mode[:4]}] {a['rule']} {a['severity']:<6} {a['evidence']}")
    print("\nRules:")
    for rule in RULES:
        print(f"  {rule.id}  {rule.title:<38} {rule.risk:<12} prod: {rule.kql}")
    silent = [r["scenario"] for r in results if not r["secure"]["alerts"]]
    if silent:
        print(f"\nBlocked silently in secure mode (prevented, but no alert): {', '.join(silent)}")
    print("\nEvery successful attack was detected." if not missed
          else f"\nUNDETECTED successful attacks: {', '.join(missed)}")
    return not missed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alerts", action="store_true", help="print every alert's evidence")
    parser.add_argument("--only", help="run scenarios whose name contains this text")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args(argv)
    results = collect(args.only)
    if not results:
        parser.error(f"no scenario matches {args.only!r}")
    if args.json:
        print(json.dumps(results, indent=2))
        return 0 if all(r["vulnerable"]["alerts"] or not r["vulnerable"]["compromised"]
                        for r in results) else 1
    return 0 if matrix(results, args.alerts) else 1


if __name__ == "__main__":
    sys.exit(main())
