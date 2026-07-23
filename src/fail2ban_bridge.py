"""
fail2ban_bridge.py
Lit le log Fail2ban en temps réel et convertit chaque bannissement détecté
en une alerte au format JSON compatible avec le reste du pipeline.
"""

import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

FAIL2BAN_LOG = Path("/var/log/fail2ban.log")
OUTPUT_DIR = Path("data/raw_alerts")

BAN_PATTERN = re.compile(r"\[(?P<jail>\w+)\] Ban (?P<ip>[\d.]+)")


def convert_to_alert(ip: str, jail: str) -> dict:
    return {
        "alert_id": uuid.uuid4().hex[:8],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "fail2ban",
        "src_ip": ip,
        "alert_type": "ssh_bruteforce",
        "severity_raw": "high",
        "details": {
            "attempts": None,
            "target_port": 22,
            "username_tried": None,
            "jail": jail,
        },
    }


def write_alert(alert: dict) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    file_path = OUTPUT_DIR / f"alert_{alert['alert_id']}.json"
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(alert, f, indent=2)
    print(f"Alerte réelle capturée : {alert['src_ip']} -> {file_path.name}")


def tail_log(log_path: Path):
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(1)
                continue
            yield line


def main():
    if not FAIL2BAN_LOG.exists():
        print(f"Fichier introuvable : {FAIL2BAN_LOG}")
        return

    print("Écoute du log Fail2ban en cours... (Ctrl+C pour arrêter)")
    for line in tail_log(FAIL2BAN_LOG):
        match = BAN_PATTERN.search(line)
        if match:
            ip = match.group("ip")
            jail = match.group("jail")
            alert = convert_to_alert(ip, jail)
            write_alert(alert)


if __name__ == "__main__":
    main()
