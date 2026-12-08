from unittest.mock import patch

from fastapi.testclient import TestClient

from main import app
from schemas import GeminiAnalysisPayload

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "gemini_configured" in data


def test_fallback_when_api_key_is_placeholder(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "your_gemini_api_key_here")
    response = client.post(
        "/api/analyze",
        json={
            "input_type": "sms",
            "content": "URGENT: Your SBI KYC is suspended. Click http://bit.ly/sbi-kyc-now and enter UPI PIN to verify.",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["analysis_source"] == "rule_based_fallback"
    assert data["risk_level"] in ("High", "Critical")
    assert data["risk_score"] >= 75
    assert len(data["detected_scam_patterns"]) >= 2
    assert "not a verified fraud finding" in data["disclaimer"].lower()


def test_fallback_when_gemini_raises_error(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-real-looking-key-123456")
    with patch("analyzer._call_gemini_sync", side_effect=RuntimeError("Network timeout")):
        response = client.post(
            "/api/analyze",
            json={
                "input_type": "upi_request",
                "content": "upi://pay?pa=refund-support@okaxis&pn=Refund&am=4999&tn=Claim%20Cashback",
            },
        )
    assert response.status_code == 200
    data = response.json()
    assert data["analysis_source"] == "rule_based_fallback"
    assert "RuntimeError" in (data["fallback_reason"] or "")
    assert data["risk_score"] >= 50
    assert any("UPI" in item for item in data["detected_scam_patterns"])


def test_gemini_success_path(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-real-looking-key-123456")
    mock_payload = GeminiAnalysisPayload(
        risk_level="High",
        risk_score=88,
        detected_scam_patterns=["Phishing URL", "KYC Urgency"],
        explanation="Message pressures the user to click a deceptive link under threat of account suspension.",
        recommended_actions=["Do not open the link", "Check status in your official bank app"],
    )
    with patch("analyzer._call_gemini_sync", return_value=mock_payload):
        response = client.post(
            "/api/analyze",
            json={
                "input_type": "url",
                "content": "https://hdfc-kyc-update.xyz/verify",
            },
        )
    assert response.status_code == 200
    data = response.json()
    assert data["analysis_source"] == "gemini"
    assert data["fallback_reason"] is None
    assert data["risk_level"] == "High"
    assert data["risk_score"] == 88
    assert data["detected_scam_patterns"] == ["Phishing URL", "KYC Urgency"]
    assert "ai-assisted assessment" in data["disclaimer"].lower()


def test_empty_content_rejected():
    response = client.post("/api/analyze", json={"content": "   ", "input_type": "auto"})
    assert response.status_code == 422

