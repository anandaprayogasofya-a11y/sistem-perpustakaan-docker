import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from app import create_app
from tests.conftest import extract_csrf_token, login_client

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _get_audit_actions(db_path: str) -> list[tuple[str, str, str]]:
    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT username, action, outcome FROM audit_logs ORDER BY id ASC"
        ).fetchall()
    return [(r[0], r[1], r[2]) for r in rows]


def test_pdf_1_login_success_admin_and_user(client, env_vars):
    """PDF Test 1: Valid username + valid password logs in successfully."""
    resp = login_client(client, env_vars["ADMIN_USERNAME"], env_vars["ADMIN_PASSWORD"])
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/")

    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert env_vars["ADMIN_USERNAME"] in dashboard.get_data(as_text=True)

    actions = _get_audit_actions(env_vars["DATABASE_PATH"])
    assert (env_vars["ADMIN_USERNAME"], "LOGIN_SUCCESS", "ALLOW") in actions


def test_pdf_2_login_wrong_password_rejected(client, env_vars):
    """PDF Test 2: Valid username + wrong password is rejected (401)."""
    resp = login_client(client, env_vars["ADMIN_USERNAME"], "WrongPassword!999")
    assert resp.status_code == 401
    html = resp.get_data(as_text=True)
    assert "Username atau password salah" in html

    dashboard = client.get("/", follow_redirects=False)
    assert dashboard.status_code == 302
    assert "/login" in dashboard.headers["Location"]

    actions = _get_audit_actions(env_vars["DATABASE_PATH"])
    assert (env_vars["ADMIN_USERNAME"], "LOGIN_FAILED", "DENY") in actions


def test_pdf_3_user_cannot_access_admin_or_write_routes(user_client, env_vars):
    """PDF Test 3: USER role is denied (403) on /admin and all write endpoints."""
    admin_resp = user_client.get("/admin")
    assert admin_resp.status_code == 403
    assert "403" in admin_resp.get_data(as_text=True)

    # Fetch CSRF token from a read-only page so CSRF passes and RBAC is tested directly
    dash_html = user_client.get("/").get_data(as_text=True)
    token = extract_csrf_token(dash_html)

    write_requests = [
        ("POST", "/books/create", {"title": "Hack", "author": "X", "isbn": "999", "stock": "1", "csrf_token": token}),
        ("GET", "/books/1/edit", None),
        ("POST", "/books/1/edit", {"title": "Hack", "author": "X", "isbn": "999", "stock": "1", "csrf_token": token}),
        ("POST", "/books/1/delete", {"csrf_token": token}),
        ("POST", "/members/create", {"name": "X", "email": "x@example.com", "member_code": "M99", "csrf_token": token}),
        ("GET", "/members/1/edit", None),
        ("POST", "/members/1/edit", {"name": "X", "email": "x@example.com", "member_code": "M99", "csrf_token": token}),
        ("POST", "/members/1/delete", {"csrf_token": token}),
        ("POST", "/loans/create", {"book_id": "1", "member_id": "1", "borrow_date": "2026-12-11", "csrf_token": token}),
        ("GET", "/loans/1/edit", None),
        ("POST", "/loans/1/return", {"csrf_token": token}),
        ("POST", "/loans/1/delete", {"csrf_token": token}),
    ]
    for method, path, data in write_requests:
        if method == "GET":
            res = user_client.get(path)
        else:
            res = user_client.post(path, data=data)
        assert res.status_code == 403, f"Expected 403 for USER {method} {path}, got {res.status_code}"

    actions = _get_audit_actions(env_vars["DATABASE_PATH"])
    assert (env_vars["USER_USERNAME"], "ACCESS_DENIED", "DENY") in actions


def test_pdf_4_no_hardcoded_secrets_and_fail_fast_env(tmp_path, monkeypatch):
    """PDF Test 4: No hardcoded credentials in source code; missing env fails fast."""
    app_source = (PROJECT_ROOT / "app.py").read_text(encoding="utf-8")
    forbidden_literals = ["admin123", "password123", "supersecret", "dev-secret"]
    for literal in forbidden_literals:
        assert literal not in app_source.lower(), f"Found forbidden hardcoded secret pattern: {literal}"

    # Unset SECRET_KEY -> RuntimeError
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "fail_secret.db"))
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app({"TESTING": True})

    # Set SECRET_KEY, unset ADMIN_PASSWORD on empty DB -> RuntimeError
    monkeypatch.setenv("SECRET_KEY", "valid-test-secret-key-more-than-32-chars")
    monkeypatch.setenv("ADMIN_USERNAME", "admin_x")
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.setenv("USER_USERNAME", "user_x")
    monkeypatch.setenv("USER_PASSWORD", "UserPass#123")
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD"):
        create_app({"TESTING": True})


def test_pdf_5_container_security_hardening():
    """PDF Test 5: Dockerfile uses slim base, non-root user, healthcheck, and .dockerignore excludes secrets."""
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")

    assert "FROM python:3.13-slim" in dockerfile
    assert "USER appuser" in dockerfile
    assert "EXPOSE 5000" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "SECRET_KEY=" not in dockerfile
    assert "ADMIN_PASSWORD=" not in dockerfile

    for excluded in [".env", "*.db", ".venv", "tests/"]:
        assert excluded in dockerignore


def test_csrf_protection_enforced(admin_client, env_vars):
    """POST without valid CSRF token is rejected with 403."""
    resp = admin_client.post(
        "/books/create",
        data={"title": "No CSRF", "author": "Anon", "isbn": "123-456", "stock": "2"},
    )
    assert resp.status_code == 403
    actions = _get_audit_actions(env_vars["DATABASE_PATH"])
    assert (env_vars["ADMIN_USERNAME"], "CSRF_FAILED", "DENY") in actions


def test_sql_injection_blocked_in_login_and_search(client, user_client):
    """SQL injection payloads fail safely without authentication or DB error."""
    resp = login_client(client, "' OR '1'='1", "anything")
    assert resp.status_code == 401

    search_resp = user_client.get("/books?q=' OR 1=1 --")
    assert search_resp.status_code == 200


def test_xss_payload_is_escaped_in_html(admin_client):
    """Stored script tags in book fields are escaped by Jinja2 autoescaping."""
    books_html = admin_client.get("/books").get_data(as_text=True)
    token = extract_csrf_token(books_html)

    payload = "<script>alert('xss')</script>"
    resp = admin_client.post(
        "/books/create",
        data={
            "title": payload,
            "author": "Security Author",
            "isbn": "978-0-00-000001-1",
            "stock": "3",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert payload not in body
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in body


def test_security_headers_and_cookie_flags(client, env_vars):
    """Responses include hardening headers and session cookies carry HttpOnly + SameSite=Lax."""
    resp = login_client(client, env_vars["USER_USERNAME"], env_vars["USER_PASSWORD"])
    assert resp.status_code == 302
    set_cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie

    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "Content-Security-Policy" in resp.headers


def test_health_endpoint_and_unauthenticated_redirect(client):
    """Health endpoint returns 200 ok; protected routes redirect to /login."""
    health = client.get("/health")
    assert health.status_code == 200
    assert health.get_json() == {"status": "ok"}

    for path in ["/", "/books", "/members", "/loans", "/admin"]:
        resp = client.get(path, follow_redirects=False)
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]
