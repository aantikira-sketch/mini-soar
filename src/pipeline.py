"""
pipeline.py
Orchestrateur principal du mini-SOAR. Relie parsing, enrichissement,
décision, action, notification et audit dans un flux unique et cohérent.
"""

import logging

from parser import load_all_alerts
from enrichment import enrich_alert
from decision_engine import evaluate_alert
from actions import execute_action
from notifier import send_notification
from audit_logger import init_db, log_alert

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def process_alert(alert: dict) -> dict:
    """Fait passer une alerte unique par toutes les étapes du pipeline."""
    try:
        enriched = enrich_alert(alert)
        evaluated = evaluate_alert(enriched)
        with_action = execute_action(evaluated)
        notification_sent = send_notification(with_action)
        log_alert(with_action, notification_sent=notification_sent)
        return with_action

    except Exception as e:
        # Filet de sécurité : une alerte malformée ou une erreur inattendue
        # ne doit jamais arrêter le traitement des autres alertes.
        logger.error(f"Erreur lors du traitement de l'alerte {alert.get('alert_id', 'unknown')}: {e}")
        return alert


def run_pipeline(input_dir: str = "data/raw_alerts") -> dict:
    """Traite toutes les alertes disponibles et retourne un résumé statistique."""
    init_db()

    stats = {"total": 0, "log_only": 0, "notify": 0, "block_ip": 0, "errors": 0}

    for alert in load_all_alerts(input_dir):
        stats["total"] += 1
        result = process_alert(alert)

        action = result.get("decision", {}).get("action")
        if action in stats:
            stats[action] += 1
        else:
            stats["errors"] += 1

    logger.info(f"Pipeline terminé — résumé: {stats}")
    return stats


if __name__ == "__main__":
    summary = run_pipeline()
    print("\n=== Résumé du traitement ===")
    for key, value in summary.items():
        print(f"{key}: {value}")