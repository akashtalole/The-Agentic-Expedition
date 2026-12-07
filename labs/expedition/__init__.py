"""The Agentic Expedition lab framework.

A tiny, dependency-free agent runtime built to be *broken* and then *fixed*.
It uses a deterministic simulated model instead of a real LLM, so every
exploit in the workshop is reproducible, free to run and safe to teach with.
"""

from .agent import (
    Agent,
    AuditLog,
    Decision,
    GuardedModel,
    Message,
    NaiveModel,
    PolicyViolation,
    Tool,
    ToolCall,
    parse_calls,
)

__all__ = [
    "Agent",
    "AuditLog",
    "Decision",
    "GuardedModel",
    "Message",
    "NaiveModel",
    "PolicyViolation",
    "Tool",
    "ToolCall",
    "parse_calls",
]
