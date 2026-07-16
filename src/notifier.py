"""
notifier.py
Envoie des notifications formatées vers Discord via webhook lorsqu'une
alerte atteint le seuil "notify" ou "block_ip".
"""

import logging
import os

import requests
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env")

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL")


def format_alert_message(alert: dict) -> str:
    """Construit un message Discord lisible à partir d'une alerte évaluée."""
    decision = alert["decision"]
    enrichment = alert.get("enrichment", {})
    geo = enrichment.get("geolocation", {})

    action_emoji = {"block_ip": "🔴", "notify": "🟠", "log_only": "🟢"}
    emoji = action_emoji.get(decision["action"], "⚪")

    message = (
        f"{emoji} **Alerte détectée** — `{alert['alert_type']}`\n"
        f"IP source : `{alert['src_ip']}` ({geo.get('country', 'inconnu')})\n"
        f"Score de risque : **{decision['risk_score']}/100**\n"
        f"Action : `{decision['action']}`\n"
        f"ID alerte : `{alert['alert_id']}`"
    )
    return message


def send_notification(alert: dict) -> bool:
    """Envoie la notification uniquement si l'action n'est pas log_only.
    Retourne True/False pour l'audit, ne lève jamais d'exception."""
    action = alert["decision"]["action"]
    if action == "log_only":
        return False

    if not DISCORD_WEBHOOK_URL:
        logger.warning("DISCORD_WEBHOOK_URL manquant dans .env — notification ignorée")
        return False

    message = format_alert_message(alert)

    try:
        response = requests.post(DISCORD_WEBHOOK_URL, json={"content": message}, timeout=5)
        response.raise_for_status()
        logger.info(f"Notification envoyée pour l'alerte {alert['alert_id']}")
        return True
    except requests.exceptions.RequestException as e:
        logger.error(f"Échec d'envoi de notification: {e}")
        return False


if __name__ == "__main__":
    from parser import load_all_alerts
    from enrichment import enrich_alert
    from decision_engine import evaluate_alert

    for alert in load_all_alerts():
        evaluated = evaluate_alert(enrich_alert(alert))
        sent = send_notification(evaluated)
        print(f"Notification envoyée: {sent}")
        break