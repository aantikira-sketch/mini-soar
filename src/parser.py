"""
parser.py
Lit les alertes JSON depuis data/raw_alerts/, les valide et les normalise
avant de les transmettre au module d'enrichissement.
"""

import json
import logging
from pathlib import Path
from typing import Iterator

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

REQUIRED_FIELDS = {"alert_id", "timestamp", "src_ip", "alert_type", "severity_raw"}


def load_alert_file(file_path: Path) -> dict | None:
    """Charge et valide un fichier d'alerte. Retourne None si invalide (ne casse pas le pipeline)."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            alert = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        logger.warning(f"Fichier illisible ignoré: {file_path.name} ({e})")
        return None

    missing = REQUIRED_FIELDS - alert.keys()
    if missing:
        logger.warning(f"Alerte {file_path.name} incomplète, champs manquants: {missing}")
        return None

    return normalize_alert(alert)


def normalize_alert(alert: dict) -> dict:
    """Uniformise les champs (casse, valeurs par défaut) pour que le reste du pipeline
    n'ait pas à gérer les variations de format."""
    alert["src_ip"] = alert["src_ip"].strip()
    alert["alert_type"] = alert["alert_type"].strip().lower()
    alert["severity_raw"] = alert["severity_raw"].strip().lower()
    alert.setdefault("details", {})
    return alert


def load_all_alerts(input_dir: str = "data/raw_alerts") -> Iterator[dict]:
    """Génère les alertes valides une par une (lazy loading, utile si le dossier grossit)."""
    input_path = Path(input_dir)
    if not input_path.exists():
        logger.error(f"Dossier introuvable: {input_dir}")
        return

    for file_path in sorted(input_path.glob("alert_*.json")):
        alert = load_alert_file(file_path)
        if alert:
            yield alert


if __name__ == "__main__":
    alerts = list(load_all_alerts())
    logger.info(f"{len(alerts)} alertes valides chargées")
    if alerts:
        print(json.dumps(alerts[0], indent=2))