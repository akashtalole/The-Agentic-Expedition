"""The Summit - run every camp in both modes and print the scoreboard.

    python summit.py            # scoreboard only
    python summit.py --verbose  # include every audit log
    python summit.py --camps    # the eight camps only, without the Advanced Routes
    python summit.py --json     # machine-readable results for CI and dashboards

A green summit means every vulnerable build was exploited (the attacks are
real) and every secure build held (the defences are real). If you change a
defence and a secure build turns red, you have just found your regression.
"""

from __future__ import annotations

import argparse
import json
import sys

from camps import (
    base_camp,
    camp1_goal_hijack,
    camp2_tool_misuse,
    camp3_identity,
    camp4_supply_chain,
    camp5_memory,
    camp6_multi_agent,
    camp7_trust_rogue,
)
from expedition.scenario import report
from routes import (
    route1_relay_couloir,
    route2_argument_arete,
    route3_silent_cornice,
    route4_switchback,
    route5_avalanche_gully,
)

CAMPS = [base_camp, camp1_goal_hijack, camp2_tool_misuse, camp3_identity,
         camp4_supply_chain, camp5_memory, camp6_multi_agent, camp7_trust_rogue]
ROUTES = [route1_relay_couloir, route2_argument_arete, route3_silent_cornice,
          route4_switchback, route5_avalanche_gully]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--camps", action="store_true", help="skip the Advanced Routes")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args(argv)
    if args.json:
        args.verbose = False

    rows, ok = [], True
    for camp in CAMPS + ([] if args.camps else ROUTES):
        vuln, sec = camp.run("vulnerable"), camp.run("secure")
        if args.verbose:
            report(vuln)
            report(sec)
        good = vuln.compromised and not sec.compromised
        ok &= good
        rows.append((vuln.camp, vuln.risk,
                     "exploited" if vuln.compromised else "NOT exploited",
                     "defended" if not sec.compromised else "BREACHED",
                     "PASS" if good else "FAIL"))

    if args.json:
        print(json.dumps([dict(zip(("scenario", "risk", "vulnerable", "secure", "result"), r))
                          for r in rows], indent=2))
        return 0 if ok else 1

    widths = [max(len(r[i]) for r in rows + [("Camp", "Risk", "Vulnerable", "Secure", "")])
              for i in range(5)]
    header = ("Camp", "Risk", "Vulnerable", "Secure", "")
    print("  ".join(h.ljust(w) for h, w in zip(header, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)))
    print("\nSummit reached." if ok else "\nThe mountain is not done with you yet.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
