"""
Tests unitaires pour parser.py — vérifie la validation et la normalisation des alertes.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import pytest
from parser import normalize_alert, load_alert_file, REQUIRED_FIELDS


def test_normalize_alert_lowercases_fields():
    alert = {
        "alert_id": "abc123",
        "src_ip": "  10.0.0.1  ",
        "alert_type": "SSH_BRUTEFORCE",
        "severity_raw": "HIGH",
    }
    result = normalize_alert(alert)
    assert result["src_ip"] == "10.0.0.1"
    assert result["alert_type"] == "ssh_bruteforce"
    assert result["severity_raw"] == "high"


def test_normalize_alert_adds_default_details():
    alert = {"alert_id": "x", "src_ip": "1.1.1.1", "alert_type": "scan", "severity_raw": "low"}
    result = normalize_alert(alert)
    assert result["details"] == {}


def test_load_alert_file_valid(tmp_path):
    alert_data = {
        "alert_id": "test01",
        "timestamp": "2026-07-16T00:00:00Z",
        "src_ip": "1.2.3.4",
        "alert_type": "port_scan",
        "severity_raw": "low",
    }
    file_path = tmp_path / "alert_test01.json"
    file_path.write_text(json.dumps(alert_data))

    result = load_alert_file(file_path)
    assert result is not None
    assert result["alert_id"] == "test01"


def test_load_alert_file_missing_fields(tmp_path):
    incomplete = {"alert_id": "test02", "src_ip": "1.2.3.4"}  # champs manquants
    file_path = tmp_path / "alert_test02.json"
    file_path.write_text(json.dumps(incomplete))

    result = load_alert_file(file_path)
    assert result is None  # doit être rejeté, pas planter


def test_load_alert_file_invalid_json(tmp_path):
    file_path = tmp_path / "alert_broken.json"
    file_path.write_text("{ this is not valid json")

    result = load_alert_file(file_path)
    assert result is None