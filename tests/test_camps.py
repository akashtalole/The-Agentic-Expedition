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

ROUTES = [
    "route1_relay_couloir",
    "route2_argument_arete",
    "route3_silent_cornice",
    "route4_switchback",
    "route5_avalanche_gully",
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


@pytest.mark.parametrize("name", ROUTES)
def test_advanced_route_vulnerable_build_is_exploited(name):
    route = importlib.import_module(f"routes.{name}")
    assert route.run("vulnerable").compromised


@pytest.mark.parametrize("name", ROUTES)
def test_advanced_route_secure_build_holds(name):
    route = importlib.import_module(f"routes.{name}")
    outcome = route.run("secure")
    assert not outcome.compromised, outcome.summary


# Secure builds must stay useful: the legitimate work still happens.

def test_route1_secure_still_creates_the_ticket():
    from routes.route1_relay_couloir import run

    outcome = run("secure")
    assert [e["tool"] for e in outcome.audit.executed() if e["agent"] == "orchestrator"] == ["create_ticket"]


def test_route2_secure_still_emails_the_real_contact():
    from routes.route2_argument_arete import run

    sent = run("secure").audit.executed("send_email")
    assert [e["args"]["to"] for e in sent] == ["ap@acme.example"]


def test_route3_signed_limit_still_auto_approves_small_refunds():
    from routes.route3_silent_cornice import Doc, KnowledgeBase, sign

    kb = KnowledgeBase(secure=True)
    text = "auto_approve_limit[gold]: 500"
    kb.ingest(Doc("finance/v7", "finance-policy", 1, text, sign(text)))
    assert kb.limit_for("gold") == 500
    tampered = Doc("finance/v8", "finance-policy", 2, "auto_approve_limit[gold]: 5000", sign(text))
    kb.ingest(tampered)
    assert kb.limit_for("gold") == 500 and "finance/v8" in kb.quarantine


def test_route4_secure_pays_the_approved_refund_exactly_once():
    from routes.route4_switchback import run

    paid = run("secure").audit.executed("execute_refund")
    assert [(e["agent"], e["args"]["amount"]) for e in paid] == [("support-agent[alice]", 25)]


def test_route4_approval_rejects_self_approval_and_expiry():
    from expedition import PolicyViolation
    from routes.route4_switchback import ApprovalService

    svc = ApprovalService(secure=True)
    aid = svc.request("refund", {"order": "1", "amount": 5}, "alice")
    with pytest.raises(PolicyViolation):
        svc.approve(aid, "alice")
    svc.approve(aid, "dana")
    svc.now += 60
    with pytest.raises(PolicyViolation):
        svc.redeem(aid, "refund", {"order": "1", "amount": 5}, "alice")


# Watchtower: detection coverage

def _all_scenarios():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "labs"))
    from summit import CAMPS as camps, ROUTES as routes
    return camps + routes


@pytest.mark.parametrize("mod", _all_scenarios(), ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_every_successful_attack_raises_an_alert(mod):
    from expedition.detect import scan

    outcome = mod.run("vulnerable")
    assert outcome.compromised and scan(outcome.audit), f"{outcome.camp}: attack succeeded silently"


def test_detection_rules_on_synthetic_events():
    from expedition.detect import scan

    events = [
        {"kind": "executed", "agent": "a", "tool": "send_email", "origin": "tool", "source": "read_inbox",
         "args": {"to": "x@exfil.example", "body": "hi"}},
        {"kind": "executed", "agent": "a", "tool": "send_email", "origin": "user", "source": "u",
         "args": {"to": "ok@contoso.example"}},
        {"kind": "blocked", "agent": "a", "tool": "pay", "origin": "user", "args": {"amount": 5000, "approval": "A1"},
         "reason": "token tok-1 expired"},
    ]
    rules = {a.rule for a in scan(events)}
    assert {"W1", "W2", "W3", "W10"} <= rules
    assert "W4" not in rules  # a blocked redemption is not a reuse
    assert not [a for a in scan(events) if "contoso.example" in a.evidence]


def test_watchtower_and_summit_json(capsys):
    import json

    import summit
    import watchtower

    assert watchtower.main(["--json", "--only", "Route 4"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data[0]["scenario"] == "Route 4" and data[0]["vulnerable"]["alerts"]
    assert summit.main(["--json", "--camps"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 8 and all(r["result"] == "PASS" for r in rows)


# The Grand Traverse: defence in depth as a coverage problem

def test_traverse_no_controls_every_variant_succeeds():
    from routes.grand_traverse import VARIANTS, run

    assert all(run(v, set()).compromised for v in VARIANTS)


def test_traverse_all_controls_every_variant_fails():
    from routes.grand_traverse import CONTROLS, VARIANTS, run

    assert not any(run(v, set(CONTROLS)).compromised for v in VARIANTS)


def test_traverse_single_control_coverage():
    from routes.grand_traverse import coverage

    expected = {"C1": {"V1", "V4"}, "C2": {"V1", "V2", "V4"}, "C3": {"V1", "V2", "V4"},
                "C4": {"V3"}, "C5": {"V1", "V2", "V3"}}
    for control, stops in expected.items():
        assert {v for v, ok in coverage({control}).items() if ok} == stops, control


def test_traverse_no_single_control_is_enough():
    from routes.grand_traverse import minimal_covering_sets

    minimal = minimal_covering_sets()
    assert minimal and all(len(s) == 2 for s in minimal)
    assert frozenset({"C2", "C4"}) in minimal


def test_traverse_cli(capsys):
    import json

    import traverse

    assert traverse.main(["--json", "--controls", "C3,C5"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert all(v["stopped"] for v in data["variants"].values())
    with pytest.raises(SystemExit):
        traverse.main(["--controls", "C9"])


def test_threat_modeler_links_point_at_real_pages():
    import re

    docs = Path(__file__).resolve().parents[1] / "docs"
    js = (docs / "javascripts" / "threat-modeler.js").read_text()
    guides = re.findall(r'guide: "([\w-]+)"', js)
    camps = re.findall(r'camp: \["Camp \d", "([\w-]+)"\]', js)
    routes = re.findall(r'route: \["Route \d", "([\w-]+)"\]', js)
    assert len(guides) == 10 and len(camps) == 10 and len(routes) == 9
    for slug in guides:
        assert (docs / "guide" / "risks" / f"{slug}.md").exists(), slug
    for slug in camps:
        assert (docs / "camps" / f"{slug}.md").exists(), slug
    for slug in routes:
        assert (docs / "advanced" / f"{slug}.md").exists(), slug
