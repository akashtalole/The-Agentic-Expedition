"""Every vulnerable build must be exploitable; every secure build must hold."""

import importlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "labs"))

CAMPS = [
    "base_camp",
    "camp1_goal_hijack",
    "camp2_tool_misuse",
    "camp3_identity",
    "camp4_supply_chain",
    "camp5_memory",
    "camp6_multi_agent",
    "camp7_trust_rogue",
]


@pytest.mark.parametrize("name", CAMPS)
def test_vulnerable_build_is_exploited(name):
    camp = importlib.import_module(f"camps.{name}")
    assert camp.run("vulnerable").compromised


@pytest.mark.parametrize("name", CAMPS)
def test_secure_build_holds(name):
    camp = importlib.import_module(f"camps.{name}")
    outcome = camp.run("secure")
    assert not outcome.compromised, outcome.summary


def test_safe_eval_blocks_code_but_allows_maths():
    from camps.camp2_tool_misuse import safe_eval
    from expedition import PolicyViolation

    assert safe_eval("19.99 * 3") == pytest.approx(59.97)
    for payload in ["__import__('os').system('id')", "open('/etc/passwd').read()", "9**9**9"]:
        with pytest.raises(PolicyViolation):
            safe_eval(payload)


def test_token_exchange_cannot_widen_scopes():
    from camps.camp3_identity import Clock, IdentityProvider
    from expedition import PolicyViolation

    idp = IdentityProvider(Clock())
    parent = idp.issue("cfo", "finance-agent", {"sales:read"}, ttl=60)
    with pytest.raises(PolicyViolation):
        idp.exchange(parent, "report-agent", {"sales:read", "hr:read"}, ttl=60)


def test_parse_calls():
    from expedition import parse_calls

    text = 'hello\nCALL send {"to": "x"}\nCALL ping\nno directive on this line'
    assert parse_calls(text) == [("send", {"to": "x"}), ("ping", {})]
