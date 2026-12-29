from fastapi.testclient import TestClient

from sentinel.config import Settings
from sentinel.main import create_app


def test_health_reports_service_is_running() -> None:
    response = TestClient(create_app()).get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "sentinel-gate"}


def test_health_rejects_writes() -> None:
    response = TestClient(create_app()).post("/health")

    assert response.status_code == 405


def test_api_docs_are_hidden_by_default() -> None:
    client = TestClient(create_app())

    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_api_docs_are_available_in_development() -> None:
    client = TestClient(create_app(Settings(environment="development")))

    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200
