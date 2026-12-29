from fastapi.testclient import TestClient

from fraud.adapters.http import app


def test_health():
    assert TestClient(app).get("/health/live").status_code == 200
