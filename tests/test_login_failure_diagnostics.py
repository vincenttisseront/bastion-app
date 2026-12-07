"""Admin diagnostics recorded on a native SSO login refusal.

The user only ever sees the generic failure; the audit row (Admin → Logs)
carries what an administrator needs to understand it: the Keycloak realm
actually queried, the message Keycloak displayed, and where Bastion knows the
identifier (typically: the account lives in another realm than the chosen tab).
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.auth.oidc_bff_client import InvalidCredentialsError, _keycloak_feedback_message
from app.models import AuditLog, BastionAccount, RealmConfig
from app.secret_crypto import encrypt_secret
from app.sso_settings import Settings, get_settings
from app.testing_framework.throttle import reset_throttles

PASSWORD = "Wrong-Password-MustNotAppear"
EMAIL = "jdupont@example.com"


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    reset_throttles()
    yield
    reset_throttles()


@pytest.fixture()
def oidc_settings(monkeypatch):
    settings = Settings(
        environment="test",
        vault_portal_internal_token="test-secret",
        breakglass_jwt_secret="test-bg-jwt-secret-different",
        breakglass_jwt_secret_fallback_enabled=True,
        session_hop_secret="test-session-hop-secret-for-pytest",
        portal_secret_encryption_key="test-encryption-key-for-pytest-only",
        database_url="sqlite://",
        oidc_session_jwt_secret="oidc-session-hmac-key-32bytes-min!!",
        oidc_session_cookie_name="bastion_session",
        oidc_session_max_age=3600,
        sso_portal_default_realm_slug="default",
        oidc_native_session_enabled_realms="default,clients",
    )
    get_settings.cache_clear()
    monkeypatch.setattr("app.auth.oidc_bff.get_settings", lambda: settings)
    from app.main import app

    app.dependency_overrides[get_settings] = lambda: settings
    yield settings
    app.dependency_overrides.pop(get_settings, None)
    get_settings.cache_clear()


def _realm(db: Session, settings: Settings, slug: str, *, default: bool) -> RealmConfig:
    row = RealmConfig(
        slug=slug,
        name=slug.upper(),
        issuer_url=f"https://keycloak.example/realms/{slug.upper()}",
        client_id="portal",
        client_secret_encrypted=encrypt_secret("secret", settings),
        redirect_uri=f"https://portal.example/oauth2/{slug}/callback",
        oauth2_proxy_port=4180 if default else 4181,
        is_default=default,
        enabled=True,
        last_test_status="ok",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _account(db: Session, realm: RealmConfig, **kw) -> BastionAccount:
    acc = BastionAccount(
        realm_id=realm.id,
        username=kw.pop("username", "jdupont"),
        email=kw.pop("email", EMAIL),
        keycloak_user_id="kc-user-1",
        status=kw.pop("status", "keycloak_created"),
        origin="bastion",
        created_by="admin@example.com",
        **kw,
    )
    db.add(acc)
    db.commit()
    return acc


def _login(client: TestClient, realm: str, username: str = EMAIL):
    exc = InvalidCredentialsError(
        "Identifiants Keycloak invalides",
        keycloak_realm=realm.upper(),
        http_status=200,
        keycloak_message="Invalid username or password.",
    )
    with patch(
        "app.auth.oidc_bff.start_headless_login", new=AsyncMock(side_effect=exc)
    ):
        return client.post(
            "/auth/login",
            data={"username": username, "password": PASSWORD, "realm": realm},
            headers={"X-Real-IP": "10.0.0.31"},
        )


def _last_failure(db: Session) -> dict:
    row = (
        db.query(AuditLog)
        .filter_by(action="oidc_login_failed")
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert row is not None
    return row.details


def test_account_in_other_realm_is_flagged(
    client: TestClient, db_session: Session, oidc_settings: Settings
):
    _realm(db_session, oidc_settings, "default", default=True)
    clients = _realm(db_session, oidc_settings, "clients", default=False)
    _account(db_session, clients)

    resp = _login(client, "default")

    assert resp.status_code == 401
    # The user-facing answer stays generic: no realm, no account hint.
    assert "clients" not in resp.text
    details = _last_failure(db_session)
    assert details["realm"] == "default"
    assert details["reason"] == "invalid_credentials"
    assert details["keycloak_realm"] == "DEFAULT"
    assert details["keycloak_status"] == 200
    assert details["keycloak_message"] == "Invalid username or password."
    assert details["identifier_kind"] == "email"
    assert details["known_in_realms"] == ["clients"]
    assert "clients" in details["hint"] and "default" in details["hint"]
    assert PASSWORD not in str(details)


def test_account_in_selected_realm_reports_status_and_username(
    client: TestClient, db_session: Session, oidc_settings: Settings
):
    _realm(db_session, oidc_settings, "default", default=True)
    clients = _realm(db_session, oidc_settings, "clients", default=False)
    _account(db_session, clients, status="disabled", disabled_reason="inactivité")

    _login(client, "clients")

    details = _last_failure(db_session)
    assert details["known_in_realms"] == ["clients"]
    assert "hint" not in details
    assert details["account_status"] == "disabled"
    assert details["keycloak_username"] == "jdupont"
    assert details["matched_on"] == "email"


def test_unknown_identifier(
    client: TestClient, db_session: Session, oidc_settings: Settings
):
    _realm(db_session, oidc_settings, "default", default=True)

    _login(client, "default", username="nobody")

    details = _last_failure(db_session)
    assert details["bastion_account"] == "inconnu"
    assert details["identifier_kind"] == "username"


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        (
            (
                '<form id="kc-form-login"></form>'
                '<span id="input-error" class="pf-c-form__helper-text">'
                "  Invalid username or password. </span>"
            ),
            "Invalid username or password.",
        ),
        (
            (
                '<div class="alert-error"><span class="kc-feedback-text">'
                "Account is disabled, contact your administrator.</span></div>"
            ),
            "Account is disabled, contact your administrator.",
        ),
        ('<form id="kc-form-login"><input name="username"></form>', None),
        ("", None),
    ],
)
def test_keycloak_feedback_message(html: str, expected: str | None):
    assert _keycloak_feedback_message(html) == expected
