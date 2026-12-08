import pytest

import app as verdict_app


@pytest.fixture
def client():
    verdict_app.app.config["TESTING"] = True
    return verdict_app.app.test_client()


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.get_json()["status"] == "ok"


def test_analyze_requires_text(client):
    r = client.post("/analyze", data={"message": "   "})
    assert r.get_json()["error"] == "No text provided."


def test_homoglyph_overrides_safe_prediction(client):
    r = client.post("/analyze", data={"message": "see you at the pаrk later"})
    body = r.get_json()
    assert body["verdict"] == "SPAM"
    assert any("Homoglyph" in a for a in body["alerts"])


def test_security_headers(client):
    r = client.get("/health")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"


def test_unknown_route_404(client):
    assert client.get("/nope").status_code == 404


def test_privacy_page_and_sitemap(client):
    r = client.get("/privacy")
    assert r.status_code == 200 and b"never" in r.data
    assert b"/privacy" in client.get("/sitemap.xml").data
    assert b'href="/privacy"' in client.get("/").data
