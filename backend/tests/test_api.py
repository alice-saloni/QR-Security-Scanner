"""Tests for the FastAPI endpoints."""

import io

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_root():
    resp = client.get("/")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "QR Security Scanner API"


def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert "ml_model_loaded" in data


def test_scan_text_url():
    resp = client.post("/api/scan/text", data={"payload": "https://www.google.com"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["content_type"] == "url"
    assert data["score"] is not None
    assert "final_score" in data["score"]
    assert "verdict" in data["score"]


def test_scan_text_plain():
    resp = client.post("/api/scan/text", data={"payload": "Hello, just a test"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["content_type"] == "text"


def test_scan_text_wifi():
    resp = client.post("/api/scan/text", data={"payload": "WIFI:T:WPA;S:MyNet;P:pass123;;"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["content_type"] == "wifi"


def test_scan_text_empty():
    resp = client.post("/api/scan/text", data={"payload": ""})
    assert resp.status_code == 400


def test_scan_image_invalid():
    resp = client.post(
        "/api/scan/image",
        files={"file": ("test.txt", io.BytesIO(b"not an image"), "text/plain")},
    )
    assert resp.status_code == 400


def test_list_reports():
    resp = client.get("/api/reports")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_get_report_not_found():
    resp = client.get("/api/reports/999999")
    assert resp.status_code == 404
