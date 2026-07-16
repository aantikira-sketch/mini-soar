"""
actions.py
Applique les actions décidées par le moteur de décision (blocage IP).
Mode dry-run par défaut : aucune modification réelle du système tant que
DRY_RUN n'est pas explicitement désactivé.
"""

import logging
import platform
import subprocess

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# Sécurité : toujours démarrer en dry-run. À ne désactiver que consciemment,
# jamais par défaut dans un dépôt public.
DRY_RUN = True


def block_ip(ip: str) -> dict:
    """Bloque une IP via iptables (Linux) ou simule l'action en dry-run.
    Retourne un résultat structuré pour l'audit log, jamais d'exception non gérée."""

    if DRY_RUN:
        logger.info(f"[DRY-RUN] Blocage simulé de l'IP {ip} (aucune modification réelle)")
        return {"ip": ip, "action": "block_ip", "dry_run": True, "success": True, "detail": "simulated"}

    if platform.system() != "Linux":
        logger.warning(f"Blocage réel non supporté sur {platform.system()} — simulation forcée")
        return {"ip": ip, "action": "block_ip", "dry_run": True, "success": True, "detail": "unsupported_os"}

    try:
        subprocess.run(
            ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
            check=True,
            capture_output=True,
            timeout=5,
        )
        logger.info(f"IP {ip} bloquée avec succès via iptables")
        return {"ip": ip, "action": "block_ip", "dry_run": False, "success": True, "detail": "iptables_rule_added"}

    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        logger.error(f"Échec du blocage de l'IP {ip}: {e}")
        return {"ip": ip, "action": "block_ip", "dry_run": False, "success": False, "detail": str(e)}


def execute_action(alert: dict) -> dict:
    """Exécute l'action décidée pour une alerte évaluée, ou ne fait rien si log_only."""
    action = alert["decision"]["action"]
    ip = alert["src_ip"]

    if action == "block_ip":
        result = block_ip(ip)
    elif action == "notify":
        result = {"ip": ip, "action": "notify_only", "dry_run": None, "success": True, "detail": "no_block"}
    else:
        result = {"ip": ip, "action": "log_only", "dry_run": None, "success": True, "detail": "no_action"}

    alert["action_result"] = result
    return alert


if __name__ == "__main__":
    from parser import load_all_alerts
    from enrichment import enrich_alert
    from decision_engine import evaluate_alert
    import json

    for alert in load_all_alerts():
        enriched = enrich_alert(alert)
        evaluated = evaluate_alert(enriched)
        result = execute_action(evaluated)
        print(json.dumps(result, indent=2))
        break