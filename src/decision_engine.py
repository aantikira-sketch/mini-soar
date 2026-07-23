"""
decision_engine.py
Calcule un score de risque composite à partir des données enrichies
et détermine l'action à appliquer selon les seuils définis.
"""

import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger(__name__)

# =====================================================
# Seuils de décision
# =====================================================

THRESHOLD_NOTIFY = 50
THRESHOLD_BLOCK = 80

# =====================================================
# Pondérations
# =====================================================

WEIGHT_BASE_SCORE = 0.30
WEIGHT_ABUSE_SCORE = 0.40
WEIGHT_FREQUENCY = 0.20
WEIGHT_TOR = 0.10

MAX_ATTEMPTS_NORMALIZATION = 50

# =====================================================
# Score de base selon le type d'attaque
# =====================================================

BASE_ALERT_SCORE = {
    "port_scan": 20,
    "web_exploit_attempt": 40,
    "suspicious_login": 45,
    "ssh_bruteforce": 60,
}


def compute_risk_score(alert: dict) -> float:
    """
    Calcule un score de risque compris entre 0 et 100.
    """

    enrichment = alert.get("enrichment", {})
    abuseipdb = enrichment.get("abuseipdb", {})

    # -----------------------------
    # Score de base
    # -----------------------------

    alert_type = alert.get("alert_type", "")
    base_score = BASE_ALERT_SCORE.get(alert_type, 0)

    # -----------------------------
    # Réputation AbuseIPDB
    # -----------------------------

    abuse_score = abuseipdb.get("abuse_score", 0)

    # -----------------------------
    # Nombre de tentatives
    # -----------------------------

    attempts = (
        alert.get("details", {}).get("attempts")
        or 1
    )

    frequency_score = (
        min(attempts, MAX_ATTEMPTS_NORMALIZATION)
        / MAX_ATTEMPTS_NORMALIZATION
    ) * 100

    # -----------------------------
    # Utilisation TOR
    # -----------------------------

    tor_score = 100 if abuseipdb.get("is_tor") else 0

    # -----------------------------
    # Score final
    # -----------------------------

    composite_score = (
        base_score * WEIGHT_BASE_SCORE
        + abuse_score * WEIGHT_ABUSE_SCORE
        + frequency_score * WEIGHT_FREQUENCY
        + tor_score * WEIGHT_TOR
    )

    # Politique spécifique :
    # toute brute force SSH déclenche au minimum une notification

    if (
        alert_type == "ssh_bruteforce"
        and composite_score < THRESHOLD_NOTIFY
    ):
        composite_score = THRESHOLD_NOTIFY

    # Limiter entre 0 et 100

    composite_score = max(0, min(composite_score, 100))

    return round(composite_score, 2)


def decide_action(score: float) -> str:
    """
    Détermine l'action à effectuer.
    """

    if score >= THRESHOLD_BLOCK:
        return "block_ip"

    elif score >= THRESHOLD_NOTIFY:
        return "notify"

    else:
        return "log_only"


def evaluate_alert(alert: dict) -> dict:
    """
    Ajoute le score et la décision.
    """

    score = compute_risk_score(alert)
    action = decide_action(score)

    alert["decision"] = {
        "risk_score": score,
        "action": action,
    }

    logger.info(
        f"Alerte {alert['alert_id']} | "
        f"IP {alert['src_ip']} | "
        f"Score {score} | "
        f"Action {action}"
    )

    return alert


if __name__ == "__main__":

    from parser import load_all_alerts
    from enrichment import enrich_alert
    import json

    for alert in load_all_alerts():
        enriched = enrich_alert(alert)
        evaluated = evaluate_alert(enriched)

        print(json.dumps(evaluated, indent=2))

        break
