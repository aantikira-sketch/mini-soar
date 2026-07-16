"""
Tests unitaires pour enrichment.py avec mocks — n'appelle jamais la vraie
API pour ne pas consommer le quota gratuit pendant les tests.
"""

import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from enrichment import check_abuseipdb


@patch("enrichment.requests.get")
def test_check_abuseipdb_success(mock_get, tmp_path, monkeypatch):
    monkeypatch.setattr("enrichment.CACHE_DIR", tmp_path)
    monkeypatch.setattr("enrichment.ABUSEIPDB_API_KEY", "fake_key")

    mock_response = MagicMock()
    mock_response.json.return_value = {
        "data": {"abuseConfidenceScore": 85, "totalReports": 42, "countryCode": "RU", "isTor": True}
    }
    mock_response.raise_for_status.return_value = None
    mock_get.return_value = mock_response

    result = check_abuseipdb("1.2.3.4")
    assert result["abuse_score"] == 85
    assert result["is_tor"] is True


@patch("enrichment.requests.get")
def test_check_abuseipdb_handles_network_error(mock_get, tmp_path, monkeypatch):
    monkeypatch.setattr("enrichment.CACHE_DIR", tmp_path)
    monkeypatch.setattr("enrichment.ABUSEIPDB_API_KEY", "fake_key")

    import requests
    mock_get.side_effect = requests.exceptions.ConnectionError("network down")

    result = check_abuseipdb("1.2.3.4")
    assert result["abuse_score"] == 0
    assert "error" in result