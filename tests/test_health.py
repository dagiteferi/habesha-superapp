from fastapi.testclient import TestClient

from scoring.adapters.http import app


def test_health():
    assert TestClient(app).get("/health/live").status_code == 200
