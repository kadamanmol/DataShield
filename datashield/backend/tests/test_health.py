def test_liveness(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_component_health_reports_database_and_rls(client):
    r = client.get("/v1/health")
    body = r.json()
    assert r.status_code == 200
    assert body["components"]["database"] == {"status": "ok", "row_level_security": "enforced"}
    assert body["components"]["redis"]["status"] in {"ok", "down", "not_configured"}
    assert body["status"] in {"ok", "degraded"}
    assert body["version"]


def test_request_id_header_and_error_envelope(client):
    r = client.get("/v1/auth/me", headers={"X-Request-ID": "abc123"})
    assert r.status_code == 401
    assert r.headers["X-Request-ID"] == "abc123"
    assert r.json()["error"] == {
        "code": "unauthorized",
        "message": "Not authenticated",
        "request_id": "abc123",
    }
