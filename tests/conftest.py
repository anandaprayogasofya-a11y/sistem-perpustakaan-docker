import re
from pathlib import Path

import pytest

from app import create_app


def extract_csrf_token(html: str) -> str:
    """Extract CSRF token value from rendered HTML form."""
    match = re.search(
        r'name=["\']csrf_token["\']\s+value=["\']([^"\']+)["\']',
        html,
    )
    if not match:
        match = re.search(
            r'value=["\']([^"\']+)["\']\s+name=["\']csrf_token["\']',
            html,
        )
    assert match is not None, "CSRF token input not found in HTML response"
    return match.group(1)


@pytest.fixture
def env_vars(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Provide isolated environment variables and temporary SQLite path."""
    db_file = tmp_path / "test_library.db"
    values = {
        "SECRET_KEY": "test-only-random-secret-key-at-least-32-bytes-long",
        "ADMIN_USERNAME": "test_admin",
        "ADMIN_PASSWORD": "AdminTest#Password123",
        "USER_USERNAME": "test_user",
        "USER_PASSWORD": "UserTest#Password123",
        "DATABASE_PATH": str(db_file),
        "SESSION_COOKIE_SECURE": "false",
    }
    for key, val in values.items():
        monkeypatch.setenv(key, val)
    return values


@pytest.fixture
def app_instance(env_vars: dict[str, str]):
    """Create a fresh Flask app instance backed by isolated temp SQLite DB."""
    app = create_app({"TESTING": True})
    return app


@pytest.fixture
def client(app_instance):
    """Return an unauthenticated Flask test client."""
    return app_instance.test_client()


def login_client(client, username: str, password: str):
    """Log in using the /login form including CSRF token."""
    login_page = client.get("/login")
    assert login_page.status_code == 200
    token = extract_csrf_token(login_page.get_data(as_text=True))
    return client.post(
        "/login",
        data={
            "username": username,
            "password": password,
            "csrf_token": token,
        },
        follow_redirects=False,
    )


@pytest.fixture
def admin_client(app_instance, env_vars: dict[str, str]):
    """Return an authenticated ADMIN test client."""
    test_client = app_instance.test_client()
    resp = login_client(
        test_client,
        env_vars["ADMIN_USERNAME"],
        env_vars["ADMIN_PASSWORD"],
    )
    assert resp.status_code == 302
    return test_client


@pytest.fixture
def user_client(app_instance, env_vars: dict[str, str]):
    """Return an authenticated USER (read-only) test client."""
    test_client = app_instance.test_client()
    resp = login_client(
        test_client,
        env_vars["USER_USERNAME"],
        env_vars["USER_PASSWORD"],
    )
    assert resp.status_code == 302
    return test_client
