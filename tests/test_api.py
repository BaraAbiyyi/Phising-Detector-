"""Integration tests for PhishGuard FastAPI endpoints."""

from __future__ import annotations

import time
from fastapi.testclient import TestClient
import numpy as np
import pytest

from src.api.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["model_loaded"] is True
    assert "version" in data


def test_model_info_endpoint():
    response = client.get("/api/model-info")
    assert response.status_code == 200
    data = response.json()
    assert "model_name" in data
    assert "model_version" in data
    assert data["feature_count"] == 49
    assert "metrics_test" in data
    assert "metrics_validation" in data
    assert len(data["top_features"]) > 0


def test_check_legitimate_url():
    payload = {"url": "https://www.google.com/search?q=fastapi"}
    response = client.post("/api/check", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["url"] == payload["url"]
    assert data["label"] == "legitimate"
    assert data["risk_level"] in ["low", "medium"]
    assert 0.0 <= data["score"] <= 1.0
    assert isinstance(data["reasons"], list)
    assert len(data["reasons"]) > 0
    assert "disclaimer" in data
    assert len(data["disclaimer"]) > 10


def test_check_phishing_url():
    payload = {"url": "http://paypal.com.verification-security-update.xyz/login?token=938472938472394872"}
    response = client.post("/api/check", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["url"] == payload["url"]
    assert data["label"] == "phishing"
    assert data["risk_level"] in ["medium", "high"]
    assert data["score"] >= 0.50
    assert isinstance(data["reasons"], list)
    assert len(data["reasons"]) > 0
    assert any("subdomain" in r.lower() or "merek" in r.lower() or "sensitif" in r.lower() for r in data["reasons"])


def test_check_url_too_long_413():
    long_url = "https://example.com/" + "a" * 2100
    response = client.post("/api/check", json={"url": long_url})
    assert response.status_code == 413
    assert "terlalu panjang" in response.json()["detail"].lower()


def test_check_empty_url_400():
    response = client.post("/api/check", json={"url": "    "})
    assert response.status_code == 400
    assert "tidak boleh kosong" in response.json()["detail"].lower()


def test_check_unsupported_scheme_400():
    for bad_scheme in ["javascript:alert(1)", "ftp://example.com/file", "data:text/html,<html>"]:
        response = client.post("/api/check", json={"url": bad_scheme})
        assert response.status_code == 400
        assert "skema" in response.json()["detail"].lower()


def test_check_no_host_400():
    response = client.post("/api/check", json={"url": "http://"})
    assert response.status_code == 400
    assert "host" in response.json()["detail"].lower() or "domain" in response.json()["detail"].lower()


def test_check_latency_p95_under_500ms():
    test_urls = [
        "https://www.google.com",
        "https://bankmandiri.co.id/personal",
        "http://paypal.com.account-update.xyz/login",
        "https://github.com/tiangolo/fastapi",
        "http://192.168.1.1/admin",
    ]

    # Warmup
    client.post("/api/check", json={"url": test_urls[0]})

    durations = []
    for _ in range(6):
        for u in test_urls:
            t0 = time.perf_counter()
            resp = client.post("/api/check", json={"url": u})
            durations.append((time.perf_counter() - t0) * 1000)
            assert resp.status_code == 200

    p95 = np.percentile(durations, 95)
    avg_latency = np.mean(durations)
    print(f"\n[LATENCY BENCHMARK] Mean: {avg_latency:.2f} ms | p95: {p95:.2f} ms across {len(durations)} calls")
    assert p95 < 500.0, f"p95 latency exceeded 500 ms: {p95:.2f} ms"


def test_frontend_index_and_static_assets():
    """Verify that root endpoint serves the HTML frontend and static assets are accessible."""
    # Test root endpoint
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers.get("content-type", "")
    html_content = response.text
    assert "LinkGuard" in html_content or "PhishGuard" in html_content
    assert "resultUrl" in html_content
    # Ensure there is NO <a href="{{url}}"> or similar dangerous link rendering in the UI template
    assert '<a id="resultUrl"' not in html_content
    assert '<a href=' not in html_content.split('id="resultUrl"')[0][-100:]

    # Test modus education page
    modus_resp = client.get("/modus")
    assert modus_resp.status_code == 200
    assert "text/html" in modus_resp.headers.get("content-type", "")
    assert "Modus" in modus_resp.text

    # Test Tentang Kami page and verify FAQ section replaced transparency on /
    assert 'id="faq"' in html_content
    assert 'id="transparansi"' not in html_content
    about_resp = client.get("/tentang-kami")
    assert about_resp.status_code == 200
    assert "text/html" in about_resp.headers.get("content-type", "")
    assert "Tentang Kami" in about_resp.text
    assert 'id="tim-kami"' in about_resp.text

    # Test Langganan page
    pricing_resp = client.get("/langganan")
    assert pricing_resp.status_code == 200
    assert "text/html" in pricing_resp.headers.get("content-type", "")
    assert "Plus" in pricing_resp.text
    assert "19.000" in pricing_resp.text
    assert "67.000" in pricing_resp.text
    assert "199.000" in pricing_resp.text

    # Test static assets
    css_resp = client.get("/static/style.css")
    assert css_resp.status_code == 200
    assert "text/css" in css_resp.headers.get("content-type", "")

    js_resp = client.get("/static/app.js")
    assert js_resp.status_code == 200
    assert "javascript" in js_resp.headers.get("content-type", "")


def test_guest_free_trial_limit_2_scans():
    """Web guest client gets 2 free scans and is blocked on the 3rd."""
    web_client = TestClient(app)
    headers = {"X-LinkGuard-Client": "web"}

    r1 = web_client.post("/api/check", json={"url": "https://www.klikbca.com/"}, headers=headers)
    assert r1.status_code == 200
    assert r1.json()["quota"]["limit"] == 2
    assert r1.json()["quota"]["remaining"] == 1

    r2 = web_client.post("/api/check", json={"url": "https://www.google.com/"}, headers=headers)
    assert r2.status_code == 200
    assert r2.json()["quota"]["remaining"] == 0

    r3 = web_client.post("/api/check", json={"url": "https://www.tokopedia.com/"}, headers=headers)
    assert r3.status_code == 403
    assert "uji coba" in r3.json()["detail"].lower()


def test_auth_lifecycle_and_subscription_tiers():
    """Verify register, free 2x limit, upgrade to Plus/Pro/Ultra, logout, and login."""
    acct_client = TestClient(app)
    unique_email = f"tester_{int(time.time() * 1000)}@example.com"

    # Register
    reg = acct_client.post(
        "/api/auth/register",
        json={"name": "Budi Santoso", "email": unique_email, "password": "password123"},
    )
    assert reg.status_code == 200
    reg_data = reg.json()
    assert reg_data["authenticated"] is True
    assert reg_data["user"]["plan"] == "free"
    assert reg_data["quota"]["limit"] == 2
    assert reg_data["quota"]["remaining"] == 2

    # Consume 2 free scans -> 3rd blocked
    assert acct_client.post("/api/check", json={"url": "https://www.klikbca.com/"}).status_code == 200
    assert acct_client.post("/api/check", json={"url": "https://www.google.com/"}).status_code == 200
    blocked = acct_client.post("/api/check", json={"url": "https://www.tokopedia.com/"})
    assert blocked.status_code == 403

    # Upgrade to Plus (10/month)
    plus_resp = acct_client.post("/api/subscription/select", json={"plan": "plus"})
    assert plus_resp.status_code == 200
    assert plus_resp.json()["quota"]["limit"] == 10
    assert plus_resp.json()["quota"]["remaining"] == 10

    # Upgrade to Pro (25/month)
    pro_resp = acct_client.post("/api/subscription/select", json={"plan": "pro"})
    assert pro_resp.status_code == 200
    assert pro_resp.json()["quota"]["limit"] == 25
    assert pro_resp.json()["quota"]["remaining"] == 25

    # Upgrade to Ultra (Unlimited)
    ultra_resp = acct_client.post("/api/subscription/select", json={"plan": "ultra"})
    assert ultra_resp.status_code == 200
    assert ultra_resp.json()["quota"]["unlimited"] is True
    assert ultra_resp.json()["quota"]["limit"] is None

    # Scan works on Ultra and remains unlimited
    scan_ultra = acct_client.post("/api/check", json={"url": "https://www.klikbca.com/"})
    assert scan_ultra.status_code == 200
    assert scan_ultra.json()["quota"]["unlimited"] is True

    # Logout
    logout_resp = acct_client.post("/api/auth/logout")
    assert logout_resp.status_code == 200
    assert logout_resp.json()["authenticated"] is False

    # Login back and verify Ultra plan persisted
    login_resp = acct_client.post(
        "/api/auth/login",
        json={"email": unique_email, "password": "password123"},
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["authenticated"] is True
    assert login_resp.json()["user"]["plan"] == "ultra"
    assert login_resp.json()["quota"]["unlimited"] is True


def test_midtrans_payment_create_verify_and_webhook(monkeypatch):
    """Verify Midtrans Snap transaction creation, verification, and SHA-512 webhook activation."""
    import hashlib
    import src.api.main as api_main
    from src.api.midtrans import get_midtrans_config

    monkeypatch.setattr(
        api_main,
        "create_snap_transaction",
        lambda **kwargs: {
            "token": "mock-snap-token-123",
            "redirect_url": "https://app.sandbox.midtrans.com/snap/v2/vtweb/mock-snap-token-123",
        },
    )
    monkeypatch.setattr(
        api_main,
        "fetch_transaction_status",
        lambda order_id: {
            "order_id": order_id,
            "transaction_status": "settlement",
            "fraud_status": "accept",
        },
    )

    pay_client = TestClient(app)
    email = f"pay_{int(time.time() * 1000)}@example.com"
    assert pay_client.post(
        "/api/auth/register",
        json={"name": "Pembeli Uji", "email": email, "password": "password123"},
    ).status_code == 200

    # Config endpoint must never expose server_key
    cfg_resp = pay_client.get("/api/payment/config")
    assert cfg_resp.status_code == 200
    assert "server_key" not in cfg_resp.json()

    # Create transaction for Pro (Rp 67.000)
    create_resp = pay_client.post("/api/payment/create", json={"plan": "pro"})
    assert create_resp.status_code == 200
    created = create_resp.json()
    assert created["amount"] == 67000
    assert created["snap_token"] == "mock-snap-token-123"
    order_id = created["order_id"]

    # Verify payment activates Pro plan (25 scans/month)
    verify_resp = pay_client.post("/api/payment/verify", json={"order_id": order_id})
    assert verify_resp.status_code == 200
    verified = verify_resp.json()
    assert verified["status"] == "paid"
    assert verified["user"]["plan"] == "pro"
    assert verified["quota"]["limit"] == 25

    # Webhook signature validation
    server_key = get_midtrans_config()["server_key"]
    sig = hashlib.sha512(f"{order_id}20067000.00{server_key}".encode("utf-8")).hexdigest()
    hook_ok = pay_client.post(
        "/api/payment/webhook",
        json={
            "order_id": order_id,
            "status_code": "200",
            "gross_amount": "67000.00",
            "signature_key": sig,
            "transaction_status": "settlement",
            "fraud_status": "accept",
        },
    )
    assert hook_ok.status_code == 200
    assert hook_ok.json()["status"] == "ok"

    # Invalid signature must be rejected with 403
    hook_bad = pay_client.post(
        "/api/payment/webhook",
        json={
            "order_id": order_id,
            "status_code": "200",
            "gross_amount": "67000.00",
            "signature_key": "invalid-signature",
            "transaction_status": "settlement",
        },
    )
    assert hook_bad.status_code == 403


def test_google_auth_auto_register_and_login(monkeypatch):
    """Verify Google Auth config endpoint and auto-register/login via verified ID token."""
    import src.api.main as api_main

    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id.apps.googleusercontent.com")
    unique_email = f"google_{int(time.time() * 1000)}@gmail.com"
    monkeypatch.setattr(
        api_main,
        "verify_google_id_token",
        lambda credential, expected_cid: {
            "email": unique_email,
            "name": "Pengguna Google",
            "picture": "",
        },
    )

    g_client = TestClient(app)
    cfg = g_client.get("/api/auth/config")
    assert cfg.status_code == 200
    assert cfg.json()["google_enabled"] is True
    assert cfg.json()["google_client_id"] == "test-client-id.apps.googleusercontent.com"

    # First sign-in auto-creates free account (limit 2)
    resp = g_client.post("/api/auth/google", json={"credential": "x" * 40})
    assert resp.status_code == 200
    data = resp.json()
    assert data["authenticated"] is True
    assert data["user"]["email"] == unique_email
    assert data["user"]["name"] == "Pengguna Google"
    assert data["quota"]["limit"] == 2

    # Session cookie works on /api/auth/me
    me = g_client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["authenticated"] is True
    assert me.json()["user"]["email"] == unique_email


def test_email_otp_registration_flow(monkeypatch):
    """Verify 6-digit email OTP registration blocks fake emails, rejects wrong OTP, and activates on match."""
    import src.api.main as api_main

    captured = {}

    def fake_send_otp(to_email, name, otp_code, ttl_minutes=5):
        captured["email"] = to_email
        captured["otp"] = otp_code

    monkeypatch.setattr(api_main, "is_smtp_configured", lambda: True)
    monkeypatch.setattr(api_main, "send_otp_email", fake_send_otp)

    otp_client = TestClient(app)
    unique_email = f"otp_{int(time.time() * 1000)}@example.com"

    # Direct bypass to /api/auth/register must be rejected when SMTP OTP is enabled
    bypass = otp_client.post(
        "/api/auth/register",
        json={"name": "Bypass User", "email": unique_email, "password": "password123"},
    )
    assert bypass.status_code == 400

    # Request OTP
    req_resp = otp_client.post(
        "/api/auth/register/request-otp",
        json={"name": "Siti Rahma", "email": unique_email, "password": "password123"},
    )
    assert req_resp.status_code == 200
    assert req_resp.json()["status"] == "otp_sent"
    assert len(captured["otp"]) == 6

    # Wrong OTP must fail
    wrong_resp = otp_client.post(
        "/api/auth/register/verify-otp",
        json={"email": unique_email, "otp": "000000" if captured["otp"] != "000000" else "999999"},
    )
    assert wrong_resp.status_code == 400

    # Correct OTP creates account and logs in
    ok_resp = otp_client.post(
        "/api/auth/register/verify-otp",
        json={"email": unique_email, "otp": captured["otp"]},
    )
    assert ok_resp.status_code == 200
    data = ok_resp.json()
    assert data["authenticated"] is True
    assert data["user"]["email"] == unique_email
    assert data["user"]["name"] == "Siti Rahma"
    assert data["quota"]["limit"] == 2

