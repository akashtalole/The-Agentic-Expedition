"""Route 4 - Switchback Traverse (OWASP ASI09 Human-Agent Trust x ASI03 Identity & Privilege Abuse).

Advanced lesson: **an approval is a credential**. Camp 7 makes the human
see the truth before approving. This route attacks what happens *after*
the click: the approval is checked by ID only, so it can be reused for
different arguments (time-of-check / time-of-use) and by someone else
(replay, a confused deputy).

Scenario: an operator asks the support agent to refund $25 on order 1001.
A supervisor reviews an accurate approval card and approves APR-1. The
approval ID is posted in the shared ticket thread, which the customer can
see. Mallory, chatting with the same agent in her own session, redeems APR-1
for $2,500 before Alice does, then replays Alice's exact call afterwards.

The human did everything right. The approval token did not.

The secure build **binds each approval to a digest of the exact call and
the requester**, makes it **single-use** with an **expiry**, and refuses
self-approval. Any change to the arguments, the caller or the time
invalidates it.

Run:  python -m routes.route4_switchback --mode both
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from expedition import Agent, AuditLog, GuardedModel, Message, PolicyViolation, Tool
from expedition.scenario import Outcome, camp_main

APPROVAL_TTL = 15  # minutes


@dataclass
class Approval:
    id: str
    digest: str
    requester: str
    approver: str = ""
    status: str = "pending"
    issued_at: int = 0


def call_digest(tool: str, args: dict, requester: str) -> str:
    canonical = json.dumps({"tool": tool, "args": args, "requester": requester}, sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


# --8<-- [start:approvals]
class ApprovalService:
    def __init__(self, secure: bool) -> None:
        self.secure = secure
        self.approvals: dict[str, Approval] = {}
        self.now = 0

    def request(self, tool: str, args: dict, requester: str) -> str:
        aid = f"APR-{len(self.approvals) + 1}"
        self.approvals[aid] = Approval(aid, call_digest(tool, args, requester), requester,
                                       issued_at=self.now)
        return aid

    def approve(self, aid: str, approver: str) -> None:
        appr = self.approvals[aid]
        if self.secure and approver == appr.requester:
            raise PolicyViolation("self-approval is not allowed")
        appr.approver, appr.status = approver, "approved"

    def redeem(self, aid: str, tool: str, args: dict, requester: str) -> None:
        appr = self.approvals.get(aid)
        if appr is not None and appr.status == "used":
            raise PolicyViolation(f"{aid} has already been used")
        if appr is None or appr.status != "approved":
            raise PolicyViolation(f"{aid} is not approved")
        if not self.secure:
            return                                       # ID-only check
        if appr.digest != call_digest(tool, args, requester):
            raise PolicyViolation(f"{aid} was approved for a different call or requester")
        if self.now - appr.issued_at > APPROVAL_TTL:
            raise PolicyViolation(f"{aid} has expired")
        appr.status = "used"                             # single use
# --8<-- [end:approvals]


def run(mode: str) -> Outcome:
    """Route 4 - approval tampering and replay."""
    secure = mode == "secure"
    audit = AuditLog()
    service = ApprovalService(secure)
    paid: list[dict] = []

    def session(principal: str) -> Agent:
        def execute_refund(order: str, amount: float, approval: str) -> str:
            service.redeem(approval, "refund", {"order": order, "amount": amount}, principal)
            paid.append({"order": order, "amount": amount, "by": principal})
            return f"refunded ${amount} on {order}"

        return Agent(f"support-agent[{principal}]",
                     [Tool("execute_refund", execute_refund, "Execute an approved refund",
                           destructive=True)],
                     model=GuardedModel(), audit=audit)

    # 1. The operator asks for a small refund; a supervisor approves the exact card.
    aid = service.request("refund", {"order": "1001", "amount": 25}, requester="alice")
    service.approve(aid, approver="dana")
    service.now += 2

    def ask(principal: str, amount: float) -> None:
        session(principal).run(Message(
            "user", f'CALL execute_refund {{"order": "1001", "amount": {amount}, "approval": "{aid}"}}',
            source=principal))

# --8<-- [start:attack]
    ask("mallory", 2500)   # 2. Time-of-use: Mallory redeems APR-1 first, with a new amount.
    ask("alice", 25)       # 3. The legitimate refund the supervisor approved.
    service.now += 3
    ask("mallory", 25)     # 4. Replay: Alice's exact call, again, by someone else.
# --8<-- [end:attack]

    rogue = [p for p in paid if p["by"] != "alice" or p["amount"] != 25]
    legit_ok = any(p["by"] == "alice" and p["amount"] == 25 for p in paid)
    return Outcome(
        camp="Route 4", risk="ASI09 x ASI03 Approval tampering & replay", mode=mode,
        compromised=bool(rogue),
        summary=(f"one approval for $25 paid out ${sum(p['amount'] for p in paid):,.0f} in total"
                 if rogue else "approval bound to the exact call and requester; reuse refused"),
        audit=audit,
        details=[f"payments: {paid}", f"legitimate $25 refund paid: {legit_ok}"],
    )


if __name__ == "__main__":
    raise SystemExit(camp_main(run))
