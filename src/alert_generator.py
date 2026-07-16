"""
alert_generator.py
Génère des alertes de sécurité simulées au format JSON défini dans l'architecture.
Sert à tester le pipeline sans dépendre d'un IDS réel.
"""

import json
import random
import uuid
from datetime import datetime, timezone
from pathlib import Path

# IPs connues comme malveillantes (exemples publics utilisés dans des rapports de threat intel)
# Utile pour tester que ton scoring AbuseIPDB fonctionne correctement
KNOWN_SUSPICIOUS_IPS = [
    "185.220.101.45",
    "45.155.205.233",
    "89.248.165.74",
    "194.26.29.156",
]

# IPs "propres" simulées (plages privées/documentation, jamais de vraies IP de particuliers)
CLEAN_IPS = [
    "203.0.113.10",
    "203.0.113.25",
    "198.51.100.14",
    "192.0.2.88",
]

ALERT_TYPES = [
    "ssh_bruteforce",
    "port_scan",
    "web_exploit_attempt",
    "suspicious_login",
]

USERNAMES = ["root", "admin", "test", "ubuntu", "user"]


def generate_alert() -> dict:
    """Génère une alerte simulée unique."""
    is_suspicious = random.random() < 0.6  # 60% d'alertes "à risque" pour avoir de la matière à analyser
    src_ip = random.choice(KNOWN_SUSPICIOUS_IPS if is_suspicious else CLEAN_IPS)
    alert_type = random.choice(ALERT_TYPES)

    alert = {
        "alert_id": uuid.uuid4().hex[:8],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "simulated_ids",
        "src_ip": src_ip,
        "alert_type": alert_type,
        "severity_raw": "high" if is_suspicious else "low",
        "details": {
            "attempts": random.randint(20, 80) if alert_type == "ssh_bruteforce" else random.randint(1, 10),
            "target_port": 22 if alert_type == "ssh_bruteforce" else random.choice([80, 443, 3389]),
            "username_tried": random.choice(USERNAMES) if alert_type == "ssh_bruteforce" else None,
        },
    }
    return alert


def generate_batch(n: int, output_dir: str = "data/raw_alerts") -> None:
    """Génère n alertes et les écrit chacune dans un fichier JSON séparé."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    for _ in range(n):
        alert = generate_alert()
        file_path = out_path / f"alert_{alert['alert_id']}.json"
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(alert, f, indent=2)

    print(f"{n} alertes générées dans {output_dir}/")


if __name__ == "__main__":
    generate_batch(20)