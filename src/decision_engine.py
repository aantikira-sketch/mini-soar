"""
decision_engine.py
Calcule un score de risque composite à partir des données enrichies
et détermine l'action à appliquer selon les seuils définis.
"""

import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# Seuils définis en phase de conception (jour 1-2)
THRESHOLD_NOTIFY = 50
THRESHOLD_BLOCK = 80

# Pondérations du score composite — documentées et justifiées dans architecture.md
WEIGHT_ABUSE_SCORE = 0.5
WEIGHT_FREQUENCY = 0.3
WEIGHT_TOR = 0.2

# Normalisation de la fréquence : au-delà de ce nombre de tentatives, on considère le max (100)
MAX_ATTEMPTS_NORMALIZATION = 50


def compute_risk_score(alert: dict) -> float:
    """Calcule un score de risque de 0 à 100 à partir des données enrichies."""
    enrichment = alert.get("enrichment", {})
    abuseipdb = enrichment.get("abuseipdb", {})

    abuse_score = abuseipdb.get("abuse_score", 0)

    attempts = alert.get("details", {}).get("attempts", 0) or 0
    frequency_score = min(attempts / MAX_ATTEMPTS_NORMALIZATION, 1.0) * 100

    tor_score = 100 if abuseipdb.get("is_tor") else 0

    composite_score = (
        abuse_score * WEIGHT_ABUSE_SCORE
        + frequency_score * WEIGHT_FREQUENCY
        + tor_score * WEIGHT_TOR
    )

    return round(composite_score, 2)


def decide_action(score: float) -> str:
    """Retourne l'action à appliquer selon le score : log_only, notify, ou block_ip."""
    if score >= THRESHOLD_BLOCK:
        return "block_ip"
    elif score >= THRESHOLD_NOTIFY:
        return "notify"
    else:
        return "log_only"


def evaluate_alert(alert: dict) -> dict:
    """Ajoute le score et la décision à l'alerte enrichie."""
    score = compute_risk_score(alert)
    action = decide_action(score)

    alert["decision"] = {
        "risk_score": score,
        "action": action,
    }

    logger.info(
        f"Alerte {alert['alert_id']} — IP {alert['src_ip']} — score {score} — action: {action}"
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