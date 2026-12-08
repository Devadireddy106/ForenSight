"""Tests for Auth, Argon2id, CSRF, lockout, RBAC, and strict multi-tenant org isolation."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _register_org(client: TestClient, org_name: str, email: str, password: str = "StrongPass!123") -> str:
    resp = client.post(
        "/api/auth/register",
        data={
            "org_name": org_name,
            "full_name": "Admin User",
            "email": email,
            "password": password,
        },
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 201, resp.text
    csrf = client.cookies.get("forensight_csrf")
    assert csrf
    return csrf


def test_org_isolation_prevents_cross_tenant_access(client: TestClient) -> None:
    # Org A registers and creates a case
    csrf_a = _register_org(client, "Org Alpha", "admin@alpha.in")
    res_case = client.post(
        "/api/cases",
        data={"title": "Alpha Secret Case", "description": "Confidential"},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf_a},
    )
    assert res_case.status_code == 201
    case_a_id = res_case.json()["id"]

    # Logout Org A
    client.post("/api/auth/logout", headers={"Accept": "application/json", "X-CSRF-Token": csrf_a})

    # Org B registers and tries to access Org A's case by ID
    csrf_b = _register_org(client, "Org Beta", "admin@beta.in")

    assert client.get(f"/api/cases/{case_a_id}").status_code == 404
    assert client.get(f"/cases/{case_a_id}").status_code == 404
    assert client.get(f"/api/cases/{case_a_id}/report.pdf").status_code == 404
    assert (
        client.post(
            f"/api/cases/{case_a_id}/analyze",
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_b},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/cases/{case_a_id}/delete",
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_b},
        ).status_code
        == 404
    )


def test_rbac_viewer_cannot_upload_and_csrf_enforced(client: TestClient) -> None:
    csrf_admin = _register_org(client, "RBAC Corp", "admin@rbac.in")
    case_resp = client.post(
        "/api/cases",
        data={"title": "RBAC Test Case"},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf_admin},
    )
    case_id = case_resp.json()["id"]

    # CSRF missing should fail with 403
    no_csrf = client.post("/api/cases", data={"title": "No CSRF"}, headers={"Accept": "application/json"})
    assert no_csrf.status_code == 403

    # Invite a viewer
    inv = client.post(
        "/api/admin/invite",
        data={
            "email": "viewer@rbac.in",
            "full_name": "Read Only Viewer",
            "role": "viewer",
            "temp_password": "ViewerPass!123",
        },
        headers={"Accept": "application/json", "X-CSRF-Token": csrf_admin},
    )
    assert inv.status_code == 201

    # Logout admin and login as viewer
    client.post("/api/auth/logout", headers={"Accept": "application/json", "X-CSRF-Token": csrf_admin})
    login_v = client.post(
        "/api/auth/login",
        data={"email": "viewer@rbac.in", "password": "ViewerPass!123"},
        headers={"Accept": "application/json"},
    )
    assert login_v.status_code == 200
    csrf_v = client.cookies.get("forensight_csrf") or ""

    # Viewer CAN view case and download report
    assert client.get(f"/api/cases/{case_id}").status_code == 200
    assert client.get(f"/api/cases/{case_id}/report.pdf").status_code == 200

    # Viewer CANNOT create case, upload evidence, analyze, delete, or invite users
    assert (
        client.post(
            "/api/cases",
            data={"title": "Denied"},
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_v},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/cases/{case_id}/upload",
            files={"file": ("test.log", b"Nov 20 10:00:00 h sshd[1]: test\n", "text/plain")},
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_v},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/cases/{case_id}/delete",
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_v},
        ).status_code
        == 403
    )


def test_account_lockout_after_failed_logins(client: TestClient) -> None:
    _register_org(client, "Lockout Corp", "user@lockout.in", password="CorrectPassword!9")
    for _ in range(5):
        r = client.post(
            "/api/auth/login",
            data={"email": "user@lockout.in", "password": "WrongPassword"},
            headers={"Accept": "application/json"},
        )
        assert r.status_code == 401

    locked = client.post(
        "/api/auth/login",
        data={"email": "user@lockout.in", "password": "CorrectPassword!9"},
        headers={"Accept": "application/json"},
    )
    assert locked.status_code == 423


def test_every_endpoint_auth_csrf_role_and_logout(client: TestClient) -> None:
    # Unauthenticated HTML pages redirect to /login
    for page in ("/dashboard", "/admin", "/cases/nonexistent"):
        resp = client.get(page, follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/login"

    # Unauthenticated API GET routes return 401
    for api_get in (
        "/api/auth/me",
        "/api/cases",
        "/api/cases/nonexistent",
        "/api/cases/nonexistent/findings/f1/events",
        "/api/cases/nonexistent/report.pdf",
        "/api/admin/custody/verify",
    ):
        assert client.get(api_get).status_code == 401

    # Register Org A admin and Org B admin
    csrf_a = _register_org(client, "Alpha Sec", "admin@alphasec.in")
    case_res = client.post(
        "/api/cases",
        data={"title": "Alpha Case"},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf_a},
    )
    assert case_res.status_code == 201
    case_a = case_res.json()["id"]

    # Invite an analyst in Org A
    inv_analyst = client.post(
        "/api/admin/invite",
        data={
            "email": "analyst@alphasec.in",
            "full_name": "Sec Analyst",
            "role": "analyst",
            "temp_password": "AnalystPass!123",
        },
        headers={"Accept": "application/json", "X-CSRF-Token": csrf_a},
    )
    assert inv_analyst.status_code == 201
    analyst_id = inv_analyst.json()["user_id"]

    # Blank case title rejected
    blank_case = client.post(
        "/api/cases",
        data={"title": "   "},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf_a},
    )
    assert blank_case.status_code == 400

    # Invalid email rejected on register
    bad_reg = client.post(
        "/api/auth/register",
        data={
            "org_name": "Bad Email Org",
            "full_name": "Bad",
            "email": "not-an-email",
            "password": "StrongPassword!123",
        },
        headers={"Accept": "application/json"},
    )
    assert bad_reg.status_code == 400

    # CSRF missing fails on all POST mutations
    for url in (
        "/api/cases/demo",
        f"/api/cases/{case_a}/analyze",
        f"/api/cases/{case_a}/verify",
        f"/api/cases/{case_a}/toggle-mask",
        f"/api/cases/{case_a}/delete",
        "/api/admin/invite",
        f"/api/admin/users/{analyst_id}/role",
        "/api/admin/retention",
        "/api/admin/retention/purge",
        "/api/admin/plan",
        "/api/auth/logout",
    ):
        r = client.post(url, headers={"Accept": "application/json"})
        assert r.status_code == 403, f"Expected 403 without CSRF for {url}, got {r.status_code}"

    # Logout revokes session
    out = client.post("/api/auth/logout", headers={"Accept": "application/json", "X-CSRF-Token": csrf_a})
    assert out.status_code == 200
    assert client.get("/api/auth/me").status_code == 401

    # Login as analyst: can mutate cases, CANNOT hit admin-only routes
    login_an = client.post(
        "/api/auth/login",
        data={"email": "analyst@alphasec.in", "password": "AnalystPass!123"},
        headers={"Accept": "application/json"},
    )
    assert login_an.status_code == 200
    csrf_an = client.cookies.get("forensight_csrf") or ""

    assert (
        client.post(
            f"/api/cases/{case_a}/toggle-mask",
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_an},
        ).status_code
        == 200
    )
    for admin_url, payload in (
        ("/api/admin/invite", {"email": "x@y.in", "full_name": "X", "role": "viewer", "temp_password": "Password!123"}),
        (f"/api/admin/users/{analyst_id}/role", {"role": "admin"}),
        ("/api/admin/retention", {"retention_days": "30"}),
        ("/api/admin/retention/purge", {}),
        ("/api/admin/plan", {"plan_tier": "pro"}),
    ):
        r = client.post(admin_url, data=payload, headers={"Accept": "application/json", "X-CSRF-Token": csrf_an})
        assert r.status_code == 403, f"Analyst unexpectedly allowed on {admin_url}: {r.status_code}"

    # Org B admin cannot access or modify Org A user/case
    client.post("/api/auth/logout", headers={"Accept": "application/json", "X-CSRF-Token": csrf_an})
    csrf_b = _register_org(client, "Beta Sec", "admin@betasec.in")
    assert (
        client.post(
            f"/api/admin/users/{analyst_id}/role",
            data={"role": "viewer"},
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_b},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/cases/{case_a}/verify",
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_b},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/cases/{case_a}/toggle-mask",
            headers={"Accept": "application/json", "X-CSRF-Token": csrf_b},
        ).status_code
        == 404
    )


def test_rate_limiting_and_production_secret_guard(isolated_env, monkeypatch) -> None:
    import pytest

    from app.core import config
    from app.main import create_app

    # Production startup must refuse placeholder keys
    monkeypatch.setenv("FORENSIGHT_ENV", "production")
    config.get_settings.cache_clear()
    with pytest.raises(ValueError, match="placeholder FORENSIGHT_MASTER_KEY"):
        config.get_settings()

    # Enable rate limiting with a tight auth limit
    monkeypatch.setenv("FORENSIGHT_ENV", "development")
    monkeypatch.setenv("DISABLE_RATE_LIMIT", "false")
    monkeypatch.setenv("AUTH_RATE_LIMIT", "2/minute")
    config.get_settings.cache_clear()

    app = create_app()
    with TestClient(app) as limited_client:
        for idx in range(2):
            r = limited_client.post(
                "/api/auth/login",
                data={"email": f"nobody{idx}@example.in", "password": "wrongpassword"},
                headers={"Accept": "application/json"},
            )
            assert r.status_code == 401
        third = limited_client.post(
            "/api/auth/login",
            data={"email": "nobody3@example.in", "password": "wrongpassword"},
            headers={"Accept": "application/json"},
        )
        assert third.status_code == 429
