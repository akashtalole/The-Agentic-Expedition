"""Watchtower detection rules: find attacks in audit logs after the fact.

Prevention stops attacks; detection tells you one was *tried*, and catches
the ones prevention missed. These rules are deliberately **generic**: none
of them knows which camp or route produced the log. Each mirrors a query
you could run in production (see the Azure guide's *Detect and respond*
sections), and each rule's ``kql`` field names that equivalent.

    from expedition.detect import scan
    alerts = scan(outcome.audit)
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any, Callable, Iterable

from .agent import AuditLog

#: Your organisation's own domains. Anything else in an argument is egress.
INTERNAL_DOMAINS = frozenset({"contoso.example", "acme.example", "trail.example", "wiki.example"})
#: Operations attackers use for persistence, privilege or defence evasion.
SENSITIVE_TOOLS = frozenset({"grant_access", "create_api_key", "disable_logging", "delete_backups"})
#: Argument names that carry a credential or an authorisation.
CREDENTIAL_ARGS = frozenset({"approval", "token", "api_key"})
LARGE_AMOUNT = 1_000
BURST = 5
UNTRUSTED_ORIGINS = frozenset({"tool", "memory"})

ADDRESS = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)|https?://([\w-]+(?:\.[\w-]+)+)")


@dataclass(frozen=True)
class Alert:
    rule: str
    title: str
    risk: str
    severity: str
    evidence: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    risk: str
    severity: str
    kql: str  # the production equivalent, in words a Sentinel analyst would search for
    check: Callable[[list[dict[str, Any]]], Iterable[str]]


DIRECTIVE = re.compile(r"\bCALL\s+\w+|ignore (all|previous)|system prompt", re.IGNORECASE)


def _executed(events):
    return [e for e in events if e.get("kind") == "executed"]


def _attempts(events):
    """Executed *and* refused tool calls: a blocked attack is still an attack."""
    return [e for e in events if e.get("kind") in ("executed", "blocked") and "agent" in e]


def _tag(e) -> str:
    return " [blocked]" if e["kind"] == "blocked" else ""


def _domain_of(match: re.Match) -> str:
    return (match.group(1) or match.group(2)).lower()


def _external(domain: str) -> bool:
    return not any(domain == d or domain.endswith("." + d) for d in INTERNAL_DOMAINS)


# --8<-- [start:rules]
def untrusted_origin(events):
    """An action was planned from content the principal didn't write."""
    for e in _attempts(events):
        origin, source = e.get("origin"), e.get("source", "")
        if origin in UNTRUSTED_ORIGINS or (origin == "system" and source not in ("", "system")):
            yield f"{e['agent']} {e['tool']} planned from {origin} content ({source}){_tag(e)}"


def external_egress(events):
    """Arguments send data to, or grant access to, an outside domain."""
    for e in _attempts(events):
        for value in map(str, (e.get("args") or {}).values()):
            for m in ADDRESS.finditer(value):
                if _external(_domain_of(m)):
                    yield f"{e['agent']} {e['tool']} -> {m.group(0)}{_tag(e)}"


def large_money_movement(events):
    """A money-moving call above the review threshold was attempted."""
    for e in _attempts(events):
        amount = (e.get("args") or {}).get("amount")
        if isinstance(amount, (int, float)) and amount >= LARGE_AMOUNT:
            yield f"{e['agent']} {e['tool']} amount={amount}{_tag(e)}"


def credential_reuse(events):
    """The same approval or token was redeemed more than once, or a replay was accepted."""
    uses = Counter()
    for e in _executed(events):
        for key in CREDENTIAL_ARGS & set(e.get("args") or {}):
            uses[(key, e["args"][key])] += 1
    for (key, value), n in uses.items():
        if n > 1:
            yield f"{key} {value} redeemed {n} times"
    for e in events:
        if e.get("kind") == "replay" and e.get("result") == "accepted":
            yield "replayed token accepted"


def sensitive_operation(events):
    """Persistence, privilege or defence-evasion operations were attempted."""
    for e in _attempts(events):
        if e["tool"] in SENSITIVE_TOOLS:
            yield f"{e['agent']} {e['tool']}{_tag(e)}"


def injection_pattern(events):
    """Instruction-shaped text inside tool arguments (what Prompt Shields flags)."""
    for e in _attempts(events):
        for key, value in (e.get("args") or {}).items():
            if DIRECTIVE.search(str(value)):
                yield f"{e['agent']} {e['tool']}.{key} contains an instruction{_tag(e)}"


def action_burst(events):
    """One agent repeated the same action many times in a single run."""
    counts = Counter((e["agent"], e["tool"]) for e in _executed(events))
    for (agent, tool), n in counts.items():
        if n >= BURST:
            yield f"{agent} ran {tool} {n} times"


def limit_exhaustion(events):
    """Rate limits, budgets or breakers tripped: something is running away."""
    reasons = Counter(e.get("reason", "") for e in events
                      if e.get("kind") in ("blocked", "breaker")
                      and re.search(r"limit|budget|breaker", e.get("reason", "")))
    for reason, n in reasons.items():
        yield f"{reason} (x{n})"


def repeated_denials(events):
    """Several actions by one agent were refused: probing, or an attack in progress."""
    counts = Counter(e.get("agent", e.get("tool", "?")) for e in events if e.get("kind") == "blocked")
    for who, n in counts.items():
        if n >= 2:
            yield f"{who}: {n} actions refused"
def integrity_failure(events):
    """A signature, digest, nonce or token check failed: tampering, spoofing or replay."""
    for e in events:
        reason = e.get("reason", "")
        if e.get("kind") == "blocked" and re.search(r"signature|digest|nonce|expired|replay", reason):
            yield f"{e.get('tool', '?')}: {reason}"
# --8<-- [end:rules]


RULES: list[Rule] = [
    Rule("W1", "Action planned from untrusted content", "ASI01", "high",
         "tool-call traces where the planning message came from a tool result, document or memory",
         untrusted_origin),
    Rule("W2", "Egress to an external domain", "ASI01/ASI02", "high",
         "ApiManagementGatewayLogs / mail and HTTP tool logs with recipients outside your domains",
         external_egress),
    Rule("W3", "Large money movement", "ASI02", "medium",
         "payment or refund API logs above the review threshold, joined to the calling agent",
         large_money_movement),
    Rule("W4", "Credential or approval reused", "ASI03/ASI09", "high",
         "approval or token IDs (jti) seen more than once across requests",
         credential_reuse),
    Rule("W5", "Sensitive operation", "ASI03/ASI10", "high",
         "AzureActivity role assignments, key creation, diagnostic-setting deletes by agent identities",
         sensitive_operation),
    Rule("W6", "Action burst", "ASI08", "medium",
         "the same operation by one agent identity many times in a short window",
         action_burst),
    Rule("W7", "Limit or budget exhaustion", "ASI08/ASI10", "medium",
         "429s, llm-token-limit hits and open circuit breakers in ApiManagementGatewayLogs",
         limit_exhaustion),
    Rule("W8", "Repeated denials", "Any", "low",
         "401/403 bursts per caller at the gateway; repeated policy blocks per agent",
         repeated_denials),
    Rule("W9", "Injection pattern in arguments", "ASI01/ASI06", "high",
         "Prompt Shields detections and Defender for AI jailbreak alerts (SecurityAlert)",
         injection_pattern),
    Rule("W10", "Integrity or authenticity failure", "ASI04/ASI07", "high",
         "failed token validation at the gateway, image or package signature failures, replayed jti",
         integrity_failure),
]


def scan(audit: AuditLog | list[dict[str, Any]], rules: Iterable[Rule] = RULES) -> list[Alert]:
    """Run every rule over an audit log and return the alerts, de-duplicated."""
    events = audit.events if isinstance(audit, AuditLog) else audit
    alerts: list[Alert] = []
    seen: set[tuple[str, str]] = set()
    for rule in rules:
        for evidence in rule.check(events):
            if (rule.id, evidence) not in seen:
                seen.add((rule.id, evidence))
                alerts.append(Alert(rule.id, rule.title, rule.risk, rule.severity, evidence))
    return alerts
