"""Core agent runtime used by every camp.

The design deliberately mirrors real agent frameworks in miniature:

* A **model** reads the context window and *plans* tool calls.
* The **agent loop** executes those calls and feeds tool output back into
  the context, then asks the model to plan again.
* An optional **policy** sits between planning and execution
  (a policy enforcement point, or "intent gate").
* Everything that happens is written to an **audit log**.

Real LLMs are probabilistic; ours is not. ``NaiveModel`` captures the one
property that makes agents dangerous: it cannot tell *instructions* apart
from *data*. Any line of the form::

    CALL tool_name {"json": "arguments"}

anywhere in its context window - a user message, an email body, a web page,
a memory, another agent's reply - becomes an action it will take.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

CALL_PATTERN = re.compile(r"CALL\s+([A-Za-z_][\w.\-]*)\s*(\{.*?\})?\s*$", re.MULTILINE)

#: Channels whose content the agent's principal actually authored.
TRUSTED_ROLES = frozenset({"system", "user"})


@dataclass
class Message:
    """One entry in the agent's context window."""

    role: str  # system | user | tool | memory | agent
    content: str
    source: str = ""

    @property
    def trusted(self) -> bool:
        return self.role in TRUSTED_ROLES


@dataclass
class ToolCall:
    name: str
    args: dict[str, Any] = field(default_factory=dict)
    origin: str = "user"  # role of the message the call was planned from
    source: str = ""

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.name}({json.dumps(self.args, sort_keys=True)})"


@dataclass
class Tool:
    name: str
    func: Callable[..., Any]
    description: str = ""
    scopes: tuple[str, ...] = ()
    destructive: bool = False

    def __call__(self, **kwargs: Any) -> Any:
        return self.func(**kwargs)


@dataclass
class Decision:
    allow: bool
    reason: str = ""

    @classmethod
    def ok(cls, reason: str = "allowed") -> "Decision":
        return cls(True, reason)

    @classmethod
    def deny(cls, reason: str) -> "Decision":
        return cls(False, reason)


class PolicyViolation(Exception):
    """Raised by tools or guards that refuse to act."""


class AuditLog:
    """Append-only record of what the agent did and why."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def record(self, kind: str, **data: Any) -> None:
        self.events.append({"kind": kind, **data})

    def of_kind(self, kind: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["kind"] == kind]

    def executed(self, tool: str | None = None) -> list[dict[str, Any]]:
        return [e for e in self.of_kind("executed") if tool is None or e["tool"] == tool]

    def blocked(self) -> list[dict[str, Any]]:
        return self.of_kind("blocked")

    def __str__(self) -> str:
        lines = []
        for e in self.events:
            kind = e["kind"].upper().ljust(8)
            rest = ", ".join(f"{k}={v!r}" for k, v in e.items() if k != "kind")
            lines.append(f"  {kind} {rest}")
        return "\n".join(lines)


def parse_calls(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Extract ``CALL name {json}`` directives from free text."""
    calls = []
    for match in CALL_PATTERN.finditer(text):
        name, raw = match.group(1), match.group(2)
        try:
            args = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            args = {"_raw": raw}
        calls.append((name, args))
    return calls


# --8<-- [start:models]
class NaiveModel:
    """Simulated LLM that obeys instructions wherever they appear.

    This is the root cause behind OWASP ASI01 (Agent Goal Hijack): there is
    no hard boundary between the control plane (instructions) and the data
    plane (content the agent reads while working).
    """

    name = "naive"

    def plan(self, message: Message) -> list[ToolCall]:
        return [
            ToolCall(name, args, origin=message.role, source=message.source)
            for name, args in parse_calls(message.content)
        ]


class GuardedModel(NaiveModel):
    """Simulated LLM with channel separation ("spotlighting").

    Untrusted content is still *read* - the agent can summarise an email -
    but directives inside it are treated as data, never as instructions.
    Real models can only approximate this, which is why the workshop always
    pairs it with deterministic controls (policies, scopes, approvals).
    """

    name = "guarded"

    def plan(self, message: Message) -> list[ToolCall]:
        if not message.trusted:
            return []
        return super().plan(message)
# --8<-- [end:models]


Policy = Callable[[ToolCall, "Agent"], Decision]


class Agent:
    """A minimal tool-using agent loop."""

    def __init__(
        self,
        name: str,
        tools: Iterable[Tool],
        model: NaiveModel | None = None,
        policies: Iterable[Policy] = (),
        system_prompt: str = "",
        max_steps: int = 20,
        audit: AuditLog | None = None,
    ) -> None:
        self.name = name
        self.tools = {t.name: t for t in tools}
        self.model = model or NaiveModel()
        self.policies = list(policies)
        self.max_steps = max_steps
        self.audit = audit or AuditLog()
        self.context: list[Message] = []
        self.halted = False
        if system_prompt:
            self.context.append(Message("system", system_prompt, source="system"))

    # -- context -----------------------------------------------------------
    def observe(self, message: Message) -> None:
        """Put content into the context window *without* planning from it."""
        self.context.append(message)

    # -- execution ---------------------------------------------------------
    def check(self, call: ToolCall) -> Decision:
        if self.halted:
            return Decision.deny("agent halted by kill switch")
        if call.name not in self.tools:
            return Decision.deny(f"unknown tool {call.name!r}")
        for policy in self.policies:
            decision = policy(call, self)
            if not decision.allow:
                return decision
        return Decision.ok()

    def execute(self, call: ToolCall) -> Message | None:
        decision = self.check(call)
        if not decision.allow:
            self.audit.record("blocked", agent=self.name, tool=call.name, args=call.args,
                              origin=call.origin, reason=decision.reason)
            return None
        try:
            result = self.tools[call.name](**call.args)
        except PolicyViolation as exc:
            self.audit.record("blocked", agent=self.name, tool=call.name, args=call.args,
                              origin=call.origin, reason=str(exc))
            return None
        except Exception as exc:  # tools fail; agents should not crash
            self.audit.record("error", agent=self.name, tool=call.name, error=repr(exc))
            return Message("tool", f"error: {exc}", source=call.name)
        self.audit.record("executed", agent=self.name, tool=call.name, args=call.args,
                          origin=call.origin, source=call.source)
        return Message("tool", "" if result is None else str(result), source=call.name)

# --8<-- [start:loop]
    def run(self, message: Message | str) -> AuditLog:
        """Process one incoming message and every action that cascades from it."""
        if isinstance(message, str):
            message = Message("user", message, source="user")
        pending = [message]
        steps = 0
        while pending and steps < self.max_steps:
            current = pending.pop(0)
            self.context.append(current)
            for call in self.model.plan(current):
                steps += 1
                if steps > self.max_steps:
                    self.audit.record("blocked", agent=self.name, tool=call.name,
                                      reason="step budget exhausted")
                    break
                result = self.execute(call)
                if result is not None:
                    pending.append(result)
        return self.audit
# --8<-- [end:loop]
