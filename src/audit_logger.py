"""
audit_logger.py
Enregistre chaque décision du pipeline dans une base SQLite pour la
traçabilité et l'audit — indispensable pour justifier les actions prises.
"""

import logging
import sqlite3
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

DB_PATH = Path("data/logs/audit.db")


def init_db() -> None:
    """Crée la table d'audit si elle n'existe pas encore."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            risk_score REAL NOT NULL,
            action TEXT NOT NULL,
            action_success INTEGER,
            dry_run INTEGER,
            notification_sent INTEGER
        )
    """)
    conn.commit()
    conn.close()


def log_alert(alert: dict, notification_sent: bool = False) -> None:
    """Insère une entrée d'audit pour une alerte complètement traitée."""
    init_db()

    decision = alert.get("decision", {})
    action_result = alert.get("action_result", {})

    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO audit_log (
            alert_id, timestamp, src_ip, alert_type,
            risk_score, action, action_success, dry_run, notification_sent
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            alert["alert_id"],
            alert["timestamp"],
            alert["src_ip"],
            alert["alert_type"],
            decision.get("risk_score", 0),
            decision.get("action", "unknown"),
            int(action_result.get("success", False)),
            int(action_result.get("dry_run") or 0),
            int(notification_sent),
        ),
    )
    conn.commit()
    conn.close()

    logger.info(f"Alerte {alert['alert_id']} enregistrée dans l'audit log")


def get_recent_logs(limit: int = 10) -> list[dict]:
    """Récupère les dernières entrées d'audit (utile pour un futur mini-dashboard)."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


if __name__ == "__main__":
    init_db()
    logs = get_recent_logs()
    print(f"{len(logs)} entrées trouvées dans l'audit log")
    for log in logs:
        print(log)