"""
Tests unitaires pour decision_engine.py — vérifie le calcul du score et
l'application des seuils. Ce sont les tests les plus importants du projet :
ils valident la logique métier centrale du SOAR.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from decision_engine import compute_risk_score, decide_action, THRESHOLD_NOTIFY, THRESHOLD_BLOCK


def make_alert(abuse_score=0, attempts=0, is_tor=False):
    return {
        "details": {"attempts": attempts},
        "enrichment": {"abuseipdb": {"abuse_score": abuse_score, "is_tor": is_tor}},
    }


def test_clean_ip_gives_low_score():
    alert = make_alert(abuse_score=0, attempts=2, is_tor=False)
    score = compute_risk_score(alert)
    assert score < THRESHOLD_NOTIFY


def test_high_abuse_score_pushes_toward_block():
    alert = make_alert(abuse_score=100, attempts=50, is_tor=True)
    score = compute_risk_score(alert)
    assert score >= THRESHOLD_BLOCK


def test_tor_flag_increases_score():
    alert_without_tor = make_alert(abuse_score=30, attempts=10, is_tor=False)
    alert_with_tor = make_alert(abuse_score=30, attempts=10, is_tor=True)
    assert compute_risk_score(alert_with_tor) > compute_risk_score(alert_without_tor)


def test_decide_action_thresholds():
    assert decide_action(10) == "log_only"
    assert decide_action(THRESHOLD_NOTIFY) == "notify"
    assert decide_action(THRESHOLD_BLOCK) == "block_ip"
    assert decide_action(99) == "block_ip"


def test_missing_enrichment_defaults_to_zero():
    """Une alerte sans données d'enrichissement (ex: API down) ne doit jamais planter."""
    alert = {"details": {}, "enrichment": {}}
    score = compute_risk_score(alert)
    assert score == 0