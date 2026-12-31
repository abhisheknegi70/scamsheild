"""API integration tests via FastAPI's TestClient (no network)."""

from fastapi.testclient import TestClient

from scamshield.api.main import MAX_BODY_BYTES, app
from scamshield.schemas import AnalysisResult

client = TestClient(app)


def test_health_and_meta():
    assert client.get("/healthz").json() == {"status": "ok", "service": "scamshield"}
    meta = client.get("/v1/meta").json()
    assert meta["ruleset_version"] and meta["reporting_channels_last_verified"]


def test_analyze_returns_valid_contract():
    r = client.post("/v1/analyze", json={
        "text": "Your KYC is expired. Account will be blocked today. Click http://sbi-kyc.top/x"})
    assert r.status_code == 200
    body = AnalysisResult.model_validate(r.json())
    assert body.risk_level == "high"
    assert body.scam_types[0].type == "bank_kyc"
    assert any("1930" in a for a in body.recommended_actions)
    assert all(e.excerpt for e in body.evidence)
    assert "http://sbi-kyc.top/x" in body.extracted_entities.urls


def test_url_only_request():
    r = client.post("/v1/analyze", json={"url": "https://bit.ly/xyz"})
    assert r.status_code == 200
    assert r.json()["evidence"]


def test_unknown_message_abstains():
    r = client.post("/v1/analyze", json={"text": "Shall we meet for lunch tomorrow at 1?"})
    assert r.json()["risk_level"] == "insufficient_info"


def test_validation_error_does_not_echo_input():
    secret = "my account number is 1234567890"
    r = client.post("/v1/analyze", json={"text": secret, "unexpected": secret})
    assert r.status_code == 422
    assert secret not in r.text


def test_empty_request_rejected():
    assert client.post("/v1/analyze", json={"text": "   "}).status_code == 422


def test_oversized_body_rejected():
    big = "a" * (MAX_BODY_BYTES + 10)
    assert client.post("/v1/analyze", json={"text": big}).status_code == 413


def test_hinglish_request_falls_back_with_limitation():
    r = client.post("/v1/analyze", json={"text": "kyc update karein", "response_language": "hinglish"})
    assert "Results in Hinglish are not available yet" in r.json()["limitations"]


def test_full_length_hindi_message_with_link_is_accepted():
    # Review finding: the old 16 KB cap rejected valid Hindi (3 bytes/char) input over HTTP.
    r = client.post("/v1/analyze", json={"text": "क" * 5000, "url": "https://example.com/" + "a" * 2000})
    assert r.status_code == 200
    assert "Hindi (Devanagari script)" in r.json()["limitations"]


def test_upi_link_in_url_box_matches_text_box_verdict():
    link = "upi://pay?pa=refund@okbank&am=4999&tn=refund"
    body = client.post("/v1/analyze", json={"url": link}).json()
    assert any(e["rule_id"] == "UP-LINK-001" for e in body["evidence"])
    assert "not checked yet" not in body["limitations"]
    text_body = client.post("/v1/analyze", json={"text": link}).json()
    # Ruleset 0.2.0: a request to PAY noted "refund" adds the weak UP-RECV-002 (0.3); both
    # boxes still agree.
    assert any(e["rule_id"] == "UP-RECV-002" for e in body["evidence"])
    assert body["risk_level"] == text_body["risk_level"] == "suspicious"


def test_same_upi_link_in_both_boxes_is_counted_once():
    link = "upi://pay?pa=refund@okaxis&am=4999"
    text = "Refund pending, pay here " + link
    a = client.post("/v1/analyze", json={"text": text}).json()
    b = client.post("/v1/analyze", json={"text": text, "url": link}).json()
    assert a["risk_score"] == b["risk_score"] and a["risk_level"] == b["risk_level"]
    assert sum(e["rule_id"] == "UP-LINK-001" for e in b["evidence"]) == 1


def test_emoji_heavy_message_fits_body_limit_with_ascii_json():
    import json
    payload = {"text": "Your parcel is held \U0001F4E6 " + "\U0001F6A8" * 4900}
    r = client.post("/v1/analyze", content=json.dumps(payload),  # ensure_ascii=True: 12 B/char
                    headers={"content-type": "application/json"})
    assert r.status_code == 200
