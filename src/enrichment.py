"""
enrichment.py
Enrichit chaque alerte avec des données de réputation IP (AbuseIPDB) et de
géolocalisation, avec cache local pour éviter de multiplier les appels API.
"""

import json
import logging
import os
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
GEOLOCATION_URL = "http://ip-api.com/json/{ip}"

CACHE_DIR = Path("data/cache")
CACHE_DIR.mkdir(parents=True, exist_ok=True)
CACHE_TTL_SECONDS = 24 * 3600  # 24h, une IP ne change pas de réputation en quelques heures


def _cache_path(ip: str) -> Path:
    return CACHE_DIR / f"{ip.replace('.', '_')}.json"


def _read_cache(ip: str) -> dict | None:
    """Retourne les données en cache si elles existent et ne sont pas expirées."""
    cache_file = _cache_path(ip)
    if not cache_file.exists():
        return None

    with open(cache_file, "r", encoding="utf-8") as f:
        cached = json.load(f)

    age = time.time() - cached["_cached_at"]
    if age > CACHE_TTL_SECONDS:
        logger.info(f"Cache expiré pour {ip}, nouvelle requête nécessaire")
        return None

    logger.info(f"Cache utilisé pour {ip} (évite un appel API)")
    return cached["data"]


def _write_cache(ip: str, data: dict) -> None:
    cache_file = _cache_path(ip)
    with open(cache_file, "w", encoding="utf-8") as f:
        json.dump({"_cached_at": time.time(), "data": data}, f)


def check_abuseipdb(ip: str) -> dict:
    """Interroge AbuseIPDB pour une IP donnée. Retourne un score de réputation
    et le nombre de signalements. Gère le cache et les erreurs réseau."""
    cached = _read_cache(ip)
    if cached:
        return cached

    if not ABUSEIPDB_API_KEY:
        logger.error("Clé API AbuseIPDB manquante — vérifie ton fichier .env")
        return {"abuse_score": 0, "total_reports": 0, "error": "no_api_key"}

    try:
        response = requests.get(
            ABUSEIPDB_URL,
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=5,
        )
        response.raise_for_status()
        data = response.json()["data"]

        result = {
            "abuse_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode"),
            "is_tor": data.get("isTor", False),
        }
        _write_cache(ip, result)
        return result

    except requests.exceptions.RequestException as e:
        logger.warning(f"Erreur API AbuseIPDB pour {ip}: {e}")
        return {"abuse_score": 0, "total_reports": 0, "error": str(e)}


def check_geolocation(ip: str) -> dict:
    """Récupère la géolocalisation via ip-api.com (gratuit, sans clé, mais limité
    à 45 requêtes/minute — suffisant pour ce projet)."""
    try:
        response = requests.get(GEOLOCATION_URL.format(ip=ip), timeout=5)
        response.raise_for_status()
        data = response.json()
        if data.get("status") == "fail":
            return {"country": "unknown", "city": "unknown"}
        return {"country": data.get("country", "unknown"), "city": data.get("city", "unknown")}
    except requests.exceptions.RequestException as e:
        logger.warning(f"Erreur géolocalisation pour {ip}: {e}")
        return {"country": "unknown", "city": "unknown"}


def enrich_alert(alert: dict) -> dict:
    """Ajoute les données d'enrichissement à une alerte."""
    ip = alert["src_ip"]
    alert["enrichment"] = {
        "abuseipdb": check_abuseipdb(ip),
        "geolocation": check_geolocation(ip),
    }
    return alert

if __name__ == "__main__":
    from parser import load_all_alerts

    for alert in load_all_alerts():
        if alert["src_ip"] in ["185.220.101.45", "45.155.205.233"]:  # force une IP suspecte
            enriched = enrich_alert(alert)
            print(json.dumps(enriched, indent=2))
            break
"""
if __name__ == "__main__":
    from parser import load_all_alerts

    for alert in load_all_alerts():
        enriched = enrich_alert(alert)
        print(json.dumps(enriched, indent=2))
        break  # teste juste la première pour économiser ton quota API
"""