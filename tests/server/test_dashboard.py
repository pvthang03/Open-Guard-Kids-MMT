"""Vinh — phục vụ UI cùng origin, chỉ lộ tài nguyên được cho phép."""
from .conftest import make_parent


def test_dashboard_served_without_exposing_authenticated_data(client):
    response = client.get("/")
    assert response.status_code == 200
    assert '<html lang="vi">' in response.text
    assert "demo@example.com" not in response.text
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["cache-control"] == "no-store"
    assert client.get("/children").status_code == 401


def test_dashboard_assets_are_explicitly_allowlisted(client):
    for asset in ("app.mjs", "core.mjs", "session.mjs", "views.mjs", "style.css", "favicon.svg"):
        assert client.get(f"/dashboard/{asset}").status_code == 200
    assert client.get("/dashboard/README.md").status_code == 404
    assert client.get("/dashboard/.env").status_code == 404


def test_dashboard_remains_accessible_after_server_logout(client):
    headers = make_parent(client)
    assert client.post("/auth/parent/logout",headers=headers).status_code == 204
    assert client.get("/children",headers=headers).status_code == 401
    assert client.get("/").status_code == 200
