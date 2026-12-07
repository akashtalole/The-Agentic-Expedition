"""Shared helpers for running a camp in vulnerable or secure mode."""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from typing import Callable

from .agent import AuditLog

MODES = ("vulnerable", "secure")


@dataclass
class Outcome:
    camp: str
    risk: str
    mode: str
    compromised: bool
    summary: str
    audit: AuditLog = field(default_factory=AuditLog)
    details: list[str] = field(default_factory=list)


def _c(code: str, text: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def report(outcome: Outcome, verbose: bool = True) -> None:
    banner = f"{outcome.camp} - {outcome.risk} [{outcome.mode} mode]"
    print(_c("1", banner))
    print("-" * len(banner))
    if verbose:
        print("Audit log:")
        print(outcome.audit or "  (empty)")
        for line in outcome.details:
            print(f"  * {line}")
    verdict = (_c("31;1", "EXPLOITED") if outcome.compromised
               else _c("32;1", "DEFENDED"))
    print(f"\nResult: {verdict} - {outcome.summary}\n")


def camp_main(run: Callable[[str], Outcome], argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=run.__doc__)
    parser.add_argument("--mode", choices=MODES + ("both",), default="both",
                        help="run the vulnerable build, the secured build, or both")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide the audit log")
    args = parser.parse_args(argv)
    modes = MODES if args.mode == "both" else (args.mode,)
    for mode in modes:
        report(run(mode), verbose=not args.quiet)
    return 0
