"""AccessGrant enforcement on /internal/subdomain-auth (audit sessions §6.2)."""

from __future__ import annotations

import respx
from httpx import Response
from sqlalchemy.orm import Session

from app.auth.breakglass import COOKIE_NAME, create_breakglass_token
from app.models import AccessGrant, App, AuditLog, RealmConfig
from app.rbac.grants_service import AccessGrantCreate, create_grant, delete_grant
from app.secret_crypto import encrypt_secret
from app.sso_settings import Settings, get_settings


KC_USER = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OIDC_URL = "http://127.0.0.1:4180/oauth2/auth"


def _settings(*, rfc1918: bool = False) -> Settings:
    return Settings(
        vault_portal_internal_token="test-secret",
        breakglass_jwt_secret="test-bg-jwt-secret",
        breakglass_jwt_secret_fallback_enabled=True,
        portal_secret_encryption_key="test-encryption-key-for-pytest-only",
        portal_domain="portal.test",
        database_url="sqlite://",
        oauth2_proxy_default_url="http://127.0.0.1:4180",
        rfc1918_bypass_enabled=rfc1918,
    )


def _override_settings(client, settings: Settings) -> None:
    get_settings.cache_clear()
    client.app.dependency_overrides[get_settings] = lambda: settings


def _app(db: Session, *, slug: str = "transfer", access_mode: str = "subdomain_proxy") -> App:
    app = App(
        slug=slug,
        label=slug.title(),
        upstream_url=f"https://{slug}.internal/",
        enabled=True,
        access_mode=access_mode,
        public_fqdn=f"{slug}.example.com",
        realm_slug="example-corp",
    )
    db.add(app)
    db.commit()
    db.refresh(app)
    return app


def _realm(db: Session) -> RealmConfig:
    settings = _settings()
    realm = RealmConfig(
        slug="example-corp",
        name="EXAMPLE-CORP",
        issuer_url="https://kc.example.com/realms/EXAMPLE-CORP",
        client_id="portal",
        client_secret_encrypted=encrypt_secret("secret", settings),
        redirect_uri="https://portal.test/oauth2/example-corp/callback",
        oauth2_proxy_port=4180,
        is_default=True,
        enabled=True,
        last_test_status="ok",
    )
    db.add(realm)
    db.commit()
    db.refresh(realm)
    return realm


def _oidc_ok(**extra_headers: str) -> Response:
    headers = {
        "X-Auth-Request-User": KC_USER,
        "X-Auth-Request-Email": "alice@example.com",
        "X-Auth-Request-Preferred-Username": "alice",
        "X-Auth-Request-Groups": "",
    }
    headers.update(extra_headers)
    return Response(202, headers=headers)


def _auth_headers(
    host: str = "transfer.example.com",
    *,
    uri: str = "/web/",
) -> dict[str, str]:
    return {
        "X-Original-Host": host,
        "X-Original-URI": uri,
        "X-Real-IP": "8.8.8.8",
        "Cookie": "_oauth2_proxy=valid",
    }


@respx.mock
def test_subdomain_auth_launch_grant_allows(client, db_session):
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(
        return_value=_oidc_ok(**{"X-Auth-Request-Groups": "alice-group,ops"})
    )

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-app") == "transfer"
    assert resp.headers.get("x-auth-source") == "oidc"
    assert resp.headers.get("x-auth-email") == "alice@example.com"
    assert resp.headers.get("x-auth-preferred-username") == "alice"
    assert resp.headers.get("x-auth-display-name") == "alice"
    groups_hdr = resp.headers.get("x-auth-groups") or ""
    assert "alice-group" in groups_hdr
    assert "ops" in groups_hdr


@respx.mock
def test_subdomain_auth_launch_grant_allows_public_proxy_app(client, db_session):
    """public_proxy apps are hidden from "Mes applications" (CATALOGUE_EXCLUDED_
    ACCESS_MODES), but an SSO-gated path on such an app still goes through
    /internal/subdomain-auth and must honour an AccessGrant like any other
    app — catalogue visibility and launch authorization are different checks.
    Regression for a bug where get_effective_apps_for_user's catalogue filter
    also silently excluded public_proxy apps from the authorization query,
    making sso_gated_paths ungrantable no matter what grant existed."""
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session, slug="www", access_mode="public_proxy")
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get(
        "/internal/subdomain-auth",
        headers=_auth_headers(host="www.example.com", uri="/admin/"),
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-app") == "www"


@respx.mock
def test_subdomain_auth_records_app_presence(client, db_session):
    from app.models import ActiveSession

    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert resp.status_code == 200

    row = (
        db_session.query(ActiveSession)
        .filter_by(kind="app", target="transfer", user_email="alice@example.com")
        .one()
    )
    assert (row.details or {}).get("presence_only") is True
    assert (row.details or {}).get("source") == "subdomain_auth"
    assert "session_cookies" not in (row.details or {})


@respx.mock
def test_subdomain_auth_warns_on_crushftp_login_bounce(client, db_session, caplog):
    """Authenticated user on /WebInterface/login.html with a live CrushAuth =
    CrushFTP invalidated the robotic session upstream (IP lock / limit) —
    must surface as a bastion-side WARNING, not only in CrushFTP.log."""
    import logging

    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    app.robotic_driver = "crushftp"
    db_session.add(app)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    headers = _auth_headers(uri="/WebInterface/login.html")
    headers["Cookie"] = (
        "_oauth2_proxy=valid; CrushAuth=1785773795018_Rn5Qq6y1rdDy7WTxayhKPSKipORdeF; "
        "currentAuth=RdeF"
    )
    with caplog.at_level(logging.WARNING, logger="app.subdomain.subdomain_auth"):
        resp = client.get("/internal/subdomain-auth", headers=headers)

    assert resp.status_code == 200
    bounce_logs = [r for r in caplog.records if "CrushFTP login bounce" in r.message]
    assert len(bounce_logs) == 1
    msg = bounce_logs[0].getMessage()
    assert "app=transfer" in msg
    assert "user=alice@example.com" in msg
    assert "client_ip=8.8.8.8" in msg
    # Cookie value must never be logged in full — fingerprint only.
    assert "1785773795018_Rn5Qq6y1rdDy7WTxayhKPSKipORdeF" not in msg
    assert "crushauth=17…#" in msg


@respx.mock
def test_subdomain_auth_no_warning_without_crushauth_or_on_normal_uri(
    client, db_session, caplog
):
    import logging

    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    app.robotic_driver = "crushftp"
    db_session.add(app)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    with caplog.at_level(logging.WARNING, logger="app.subdomain.subdomain_auth"):
        # login.html but no CrushAuth cookie → no-app-session (impersonate), silent.
        resp1 = client.get(
            "/internal/subdomain-auth",
            headers=_auth_headers(uri="/WebInterface/login.html"),
        )
        # Normal UI path with CrushAuth → allow, silent.
        headers = _auth_headers(uri="/WebInterface/new-ui/index.html")
        headers["Cookie"] = "_oauth2_proxy=valid; CrushAuth=abc123; currentAuth=c123"
        resp2 = client.get("/internal/subdomain-auth", headers=headers)

    assert resp1.status_code == 401
    assert resp1.headers.get("x-auth-error") == "no-app-session"
    assert resp2.status_code == 200
    assert not [r for r in caplog.records if "CrushFTP login bounce" in r.message]


@respx.mock
def test_subdomain_auth_no_grant_returns_401(client, db_session):
    _override_settings(client, _settings())
    _realm(db_session)
    _app(db_session)
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert resp.status_code == 401
    assert resp.headers.get("x-auth-error") == "access_denied_no_grant"

    entry = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "access_denied_no_grant")
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert entry is not None
    assert entry.target == "transfer"
    assert entry.actor == "alice@example.com"
    assert (entry.details or {}).get("uri") == "/web/"
    assert (entry.details or {}).get("host") == "transfer.example.com"


@respx.mock
def test_subdomain_auth_no_app_for_host_is_audited(client, db_session):
    _override_settings(client, _settings())
    _realm(db_session)
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "ghost.example.com",
            "X-Original-URI": "/secret/",
            "X-Real-IP": "10.0.0.9",
            "Cookie": "ignored=1",
        },
    )
    assert resp.status_code == 401
    assert resp.headers.get("x-auth-error") == "no-app-for-host:ghost.example.com"

    entry = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "access_denied_no_app")
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert entry is not None
    assert entry.target == "ghost.example.com"
    assert (entry.details or {}).get("uri") == "/secret/"


@respx.mock
def test_subdomain_auth_view_only_grant_returns_403(client, db_session):
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="view",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert resp.status_code == 401


@respx.mock
def test_subdomain_auth_revoked_grant_cuts_access_immediately(client, db_session):
    """Gap fix: cookie still valid, grant removed → 401 without waiting for expiry."""
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    grant = create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    ok = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert ok.status_code == 200

    delete_grant(db_session, grant.id)
    db_session.commit()

    denied = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert denied.status_code == 401
    assert denied.headers.get("x-auth-error") == "access_denied_no_grant"


@respx.mock
def test_breakglass_access_grant_without_grant_returns_200(client, db_session):
    """Break-glass emergency admin: full app access without any AccessGrant (2026-07-23)."""
    _override_settings(client, _settings())
    _realm(db_session)
    _app(db_session)
    # Explicit: no AccessGrant rows for this app / user.
    assert db_session.query(AccessGrant).count() == 0
    respx.get(OIDC_URL).mock(return_value=Response(401))
    token = create_breakglass_token("bg-admin", "test-bg-jwt-secret")

    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Real-IP": "8.8.8.8",
            "Cookie": f"{COOKIE_NAME}={token}",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "breakglass"
    assert resp.headers.get("x-auth-user") == "bg-admin"


@respx.mock
def test_oauth2_auth_portal_still_ok_without_app_grant(client, db_session):
    """Portal auth_request must not require an application AccessGrant."""
    _override_settings(client, _settings())
    _realm(db_session)
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get(
        "/internal/oauth2-auth",
        headers={"Cookie": "_oauth2_proxy=valid"},
    )
    assert resp.status_code == 202


OIDC_SECRET = "oidc-subdomain-hmac-key-32bytes-min!"
COOKIE = "bastion_session"


def _native_settings() -> Settings:
    return Settings(
        vault_portal_internal_token="test-secret",
        breakglass_jwt_secret="test-bg-jwt-secret",
        breakglass_jwt_secret_fallback_enabled=True,
        portal_secret_encryption_key="test-encryption-key-for-pytest-only",
        portal_domain="portal.example.com",
        database_url="sqlite://",
        oauth2_proxy_default_url="http://127.0.0.1:4180",
        rfc1918_bypass_enabled=False,
        oidc_session_jwt_secret=OIDC_SECRET,
        oidc_session_cookie_name=COOKIE,
        oidc_session_max_age=3600,
        oidc_native_session_enabled_realms="example-corp",
    )


@respx.mock
def test_subdomain_auth_accepts_native_bastion_session(client, db_session):
    """Native SSO: bastion_session must authorize subdomain apps (not Keycloak)."""
    from app.auth.oidc_bff import issue_oidc_session

    settings = _native_settings()
    _override_settings(client, settings)
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    app = _app(db_session)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        username="alice",
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
        email="alice@example.com",
        groups=(),
    )
    db_session.commit()

    oauth_route = respx.get(OIDC_URL).mock(return_value=Response(401))
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Original-URI": "/WebInterface/new-ui/index.html",
            "X-Real-IP": "8.8.8.8",
            "Cookie": f"{COOKIE}={token}",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "oidc-native"
    assert resp.headers.get("x-auth-app") == "transfer"
    assert not oauth_route.called


@respx.mock
def test_subdomain_auth_native_without_grant_returns_403(client, db_session):
    from app.auth.oidc_bff import issue_oidc_session

    settings = _native_settings()
    _override_settings(client, settings)
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    _app(db_session)
    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        username="alice",
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
    )
    db_session.commit()

    respx.get(OIDC_URL).mock(return_value=Response(401))
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Original-URI": "/",
            "X-Real-IP": "8.8.8.8",
            "Cookie": f"{COOKIE}={token}",
        },
    )
    assert resp.status_code == 401
    assert resp.headers.get("x-auth-error") == "access_denied_no_grant"


@respx.mock
def test_subdomain_auth_accepts_native_via_x_bastion_session_header(client, db_session):
    """CrushFTP upstream Cookie filter must not starve auth_request of bastion_session."""
    from app.auth.oidc_bff import issue_oidc_session

    settings = _native_settings()
    _override_settings(client, settings)
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    app = _app(db_session)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        username="alice",
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
        groups=("ARSYSTEMS-Users",),
    )
    db_session.commit()

    oauth_route = respx.get(OIDC_URL).mock(return_value=Response(401))
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Original-URI": "/WebInterface/new-ui/index.html",
            "X-Real-IP": "8.8.8.8",
            # Simulate auth_request with only CrushAuth in Cookie + explicit header.
            "Cookie": "CrushAuth=abc; currentAuth=def",
            "X-Bastion-Session-Cookie": token,
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "oidc-native"
    assert not oauth_route.called


@respx.mock
def test_subdomain_auth_resolves_app_from_host_header_fallback(client, db_session):
    from app.auth.oidc_bff import issue_oidc_session

    settings = _native_settings()
    _override_settings(client, settings)
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    app = _app(db_session)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        username="alice",
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
    )
    db_session.commit()

    respx.get(OIDC_URL).mock(return_value=Response(401))
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            # No X-Original-Host — edge misconfig; Host is the vhost FQDN.
            "Host": "transfer.example.com",
            "X-Original-URI": "/",
            "X-Real-IP": "8.8.8.8",
            "Cookie": f"{COOKIE}={token}",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-app") == "transfer"


@respx.mock
def test_subdomain_auth_unauthenticated_sets_no_session_error(client, db_session):
    settings = _native_settings()
    _override_settings(client, settings)
    _realm(db_session)
    _app(db_session)
    respx.get(OIDC_URL).mock(return_value=Response(401))
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Original-URI": "/",
            "X-Real-IP": "8.8.8.8",
        },
    )
    assert resp.status_code == 401
    assert resp.headers.get("x-auth-error", "").startswith("no-session")


@respx.mock
def test_har_transfer_loop_crushauth_cookie_x_bastion_session_accepts(
    client, db_session
):
    """
    HAR 2026-08-02: transfer request has CrushAuth + bastion_session; auth_request
    must accept via X-Bastion-Session-Cookie even when Cookie is CrushAuth-only
    (CrushFTP upstream filter must not starve subdomain-auth).
    """
    from app.models import RBACGroup
    from app.auth.oidc_bff import issue_oidc_session

    settings = _native_settings()
    _override_settings(client, settings)
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    app = _app(db_session)
    grp = RBACGroup(name="ARSYSTEMS-Users")
    db_session.add(grp)
    db_session.flush()
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="group",
            rbac_group_id=grp.id,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        username="alice",
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
        groups=("ARSYSTEMS-Users",),
    )
    db_session.commit()

    oauth_route = respx.get(OIDC_URL).mock(return_value=Response(401))
    # Simulate filtered auth_request Cookie (CrushAuth only) + explicit header.
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Original-URI": "/WebInterface/new-ui/index.html",
            "X-Real-IP": "8.8.8.8",
            "Cookie": "CrushAuth=abc123; currentAuth=def456",
            "X-Bastion-Session-Cookie": token,
        },
    )
    assert resp.status_code == 200, resp.headers
    assert resp.headers.get("x-auth-source") == "oidc-native"
    assert resp.headers.get("x-auth-app") == "transfer"
    assert not oauth_route.called


@respx.mock
def test_har_transfer_loop_accepts_session_from_jar_header(client, db_session):
    """Regex extract header when $cookie_bastion_session is empty on auth subrequest."""
    from app.models import RBACGroup
    from app.auth.oidc_bff import issue_oidc_session

    settings = _native_settings()
    _override_settings(client, settings)
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    app = _app(db_session)
    grp = RBACGroup(name="ARSYSTEMS-Users")
    db_session.add(grp)
    db_session.flush()
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="group",
            rbac_group_id=grp.id,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        username="alice",
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
        groups=("ARSYSTEMS-Users",),
    )
    db_session.commit()

    oauth_route = respx.get(OIDC_URL).mock(return_value=Response(401))
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Original-URI": "/WebInterface/new-ui/index.html",
            "X-Real-IP": "8.8.8.8",
            "Cookie": "CrushAuth=abc123; currentAuth=def456",
            "X-Bastion-Session-From-Jar": token,
        },
    )
    assert resp.status_code == 200, resp.headers
    assert resp.headers.get("x-auth-source") == "oidc-native"
    assert not oauth_route.called


@respx.mock
def test_har_garbled_starlette_cookie_falls_back_to_x_bastion_header(
    client, db_session
):
    """Invalid candidate must not prevent a later valid bastion_session source."""
    from app.auth.oidc_bff import issue_oidc_session

    settings = _native_settings()
    _override_settings(client, settings)
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    app = _app(db_session)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        username="alice",
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
    )
    db_session.commit()

    respx.get(OIDC_URL).mock(return_value=Response(401))
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Original-URI": "/index.html",
            "X-Real-IP": "8.8.8.8",
            # Bad explicit header first in candidate order; Cookie still has the JWT.
            "Cookie": f"bastion_session={token}; CrushAuth=abc",
            "X-Bastion-Session-Cookie": "not-a-valid-jwt",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "oidc-native"


@respx.mock
def test_subdomain_auth_oauth2_unreachable_returns_401_not_503(client, db_session):
    """nginx auth_request maps 503 → client 500; must stay 401 for @portal_redirect."""
    import httpx

    _override_settings(client, _settings())
    _realm(db_session)
    _app(db_session)
    respx.get(OIDC_URL).mock(side_effect=httpx.ConnectError("oauth2-proxy down"))

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())

    assert resp.status_code == 401
    assert resp.headers.get("x-auth-error") == "oauth2-unreachable"


@respx.mock
def test_subdomain_auth_teleport_agent_webapi_find_bypasses_sso(
    client, db_session
):
    """M2M path bypass must reach upstream without portal oauth2."""
    import httpx
    import json

    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session, slug="teleport")
    app.robotic_driver = "teleport"
    app.m2m_bypass_paths = json.dumps(["/webapi/find", "/webapi/host/"])
    db_session.add(app)
    db_session.commit()
    respx.get(OIDC_URL).mock(side_effect=httpx.ConnectError("oauth2-proxy down"))

    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            **_auth_headers("teleport.example.com"),
            "X-Original-URI": "/webapi/find",
        },
    )

    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "m2m-path-bypass"


@respx.mock
def test_subdomain_auth_m2m_basic_same_url(client, db_session):
    import httpx

    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session, slug="wiki")
    app.m2m_accept_basic = True
    db_session.add(app)
    db_session.commit()
    respx.get(OIDC_URL).mock(side_effect=httpx.ConnectError("oauth2-proxy down"))

    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            **_auth_headers("wiki.example.com"),
            "X-Original-URI": "/page",
            "Authorization": "Basic dXNlcjpwYXNz",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "m2m-basic"


@respx.mock
def test_subdomain_auth_m2m_basic_rejected_when_flag_off(client, db_session):
    import httpx

    _override_settings(client, _settings())
    _realm(db_session)
    _app(db_session, slug="wiki")
    respx.get(OIDC_URL).mock(side_effect=httpx.ConnectError("oauth2-proxy down"))

    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            **_auth_headers("wiki.example.com"),
            "X-Original-URI": "/page",
            "Authorization": "Basic dXNlcjpwYXNz",
        },
    )
    assert resp.status_code == 401


@respx.mock
def test_subdomain_auth_teleport_without_app_session_returns_no_app_session(
    client, db_session
):
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session, slug="teleport")
    app.robotic_driver = "teleport"
    db_session.add(app)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get(
        "/internal/subdomain-auth",
        headers=_auth_headers(host="teleport.example.com", uri="/web/"),
    )

    assert resp.status_code == 401
    assert resp.headers.get("x-auth-error") == "no-app-session"
    assert resp.headers.get("x-auth-app") == "teleport"


@respx.mock
def test_subdomain_auth_teleport_with_host_session_allows(client, db_session):
    import binascii
    import json

    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session, slug="teleport")
    app.robotic_driver = "teleport"
    db_session.add(app)
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    session_val = binascii.hexlify(
        json.dumps({"user": "admin", "sid": "sess-browser"}).encode()
    ).decode()
    headers = _auth_headers(host="teleport.example.com", uri="/web/")
    headers["Cookie"] = f"_oauth2_proxy=valid; __Host-session={session_val}"

    resp = client.get("/internal/subdomain-auth", headers=headers)

    assert resp.status_code == 200
    assert resp.headers.get("x-auth-app") == "teleport"


# ─── Perf: nginx proxy_cache opt-in (X-Accel-Expires) ──────────────────────────
# bastion-nginx caches an auth decision ONLY when FastAPI sends X-Accel-Expires
# (snippets/subdomain_auth_common.conf, no proxy_cache_valid). Only an
# authenticated ALLOW may carry it — never a 401, a bypass or break-glass.


def _grant_launch(db_session, app: App) -> None:
    create_grant(
        db_session,
        AccessGrantCreate(
            subject_type="user",
            keycloak_user_id=KC_USER,
            resource_type="application",
            application_id=app.id,
            access_level="launch",
        ),
        "admin",
    )
    db_session.commit()


@respx.mock
def test_subdomain_auth_oidc_allow_is_cacheable(client, db_session):
    _override_settings(client, _settings())
    _realm(db_session)
    _grant_launch(db_session, _app(db_session))
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())

    assert resp.status_code == 200
    assert resp.headers.get("x-accel-expires") == "10"
    # A Set-Cookie would make nginx skip the cache entirely.
    assert "set-cookie" not in resp.headers


@respx.mock
def test_subdomain_auth_native_allow_is_cacheable_with_custom_ttl(client, db_session):
    from app.auth.oidc_bff import issue_oidc_session

    settings = _native_settings()
    settings.subdomain_auth_cache_seconds = 3
    _override_settings(client, settings)
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    _grant_launch(db_session, _app(db_session))
    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        username="alice",
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
        email="alice@example.com",
        groups=(),
    )
    db_session.commit()
    respx.get(OIDC_URL).mock(return_value=Response(401))

    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Original-URI": "/WebInterface/new-ui/index.html",
            "X-Real-IP": "8.8.8.8",
            "Cookie": f"{COOKIE}={token}",
        },
    )

    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "oidc-native"
    assert resp.headers.get("x-accel-expires") == "3"


@respx.mock
def test_subdomain_auth_cache_disabled_when_ttl_zero(client, db_session):
    settings = _settings()
    settings.subdomain_auth_cache_seconds = 0
    _override_settings(client, settings)
    _realm(db_session)
    _grant_launch(db_session, _app(db_session))
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())

    assert resp.status_code == 200
    assert "x-accel-expires" not in resp.headers


@respx.mock
def test_subdomain_auth_denials_are_never_cacheable(client, db_session):
    _override_settings(client, _settings())
    _realm(db_session)
    _app(db_session)  # no AccessGrant
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    no_grant = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert no_grant.status_code == 401
    assert "x-accel-expires" not in no_grant.headers

    respx.get(OIDC_URL).mock(return_value=Response(401))
    anonymous = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert anonymous.status_code == 401
    assert "x-accel-expires" not in anonymous.headers


@respx.mock
def test_subdomain_auth_no_app_session_is_never_cacheable(client, db_session):
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session, slug="teleport")
    app.robotic_driver = "teleport"
    db_session.add(app)
    db_session.commit()
    _grant_launch(db_session, app)
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    resp = client.get(
        "/internal/subdomain-auth",
        headers=_auth_headers(host="teleport.example.com", uri="/web/"),
    )

    assert resp.status_code == 401
    assert resp.headers.get("x-auth-error") == "no-app-session"
    assert "x-accel-expires" not in resp.headers


@respx.mock
def test_subdomain_auth_breakglass_allow_is_not_cacheable(client, db_session):
    _override_settings(client, _settings())
    _realm(db_session)
    _app(db_session)
    respx.get(OIDC_URL).mock(return_value=Response(401))
    token = create_breakglass_token("bg-admin", "test-bg-jwt-secret")

    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            "X-Original-Host": "transfer.example.com",
            "X-Real-IP": "8.8.8.8",
            "Cookie": f"{COOKIE_NAME}={token}",
        },
    )

    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "breakglass"
    assert "x-accel-expires" not in resp.headers


@respx.mock
def test_subdomain_auth_crushftp_login_bounce_is_not_cacheable(client, db_session):
    """The login.html bounce must keep reaching FastAPI (IP-lock diagnosis log)."""
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    app.robotic_driver = "crushftp"
    db_session.add(app)
    db_session.commit()
    _grant_launch(db_session, app)
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())
    headers = _auth_headers(uri="/WebInterface/login.html")
    headers["Cookie"] = "_oauth2_proxy=valid; CrushAuth=abc_def; currentAuth=_def"

    resp = client.get("/internal/subdomain-auth", headers=headers)

    assert resp.status_code == 200
    assert "x-accel-expires" not in resp.headers


def test_nginx_auth_snippet_caches_only_on_fastapi_opt_in():
    """Contract of the docker auth_request location (perf cache)."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    snippet = (root / "docker/nginx/snippets/subdomain_auth_common.conf").read_text(
        encoding="utf-8"
    )
    loc = snippet.split("location = /internal/subdomain-auth {", 1)[1].split("\n}", 1)[0]
    directives = [
        " ".join(ln.split()) for ln in loc.splitlines() if not ln.strip().startswith("#")
    ]
    assert "proxy_cache subdomain_auth;" in directives
    key = next(d for d in directives if d.startswith("proxy_cache_key "))
    # Everything the decision reads: vhost, client IP, the exact Cookie jar sent.
    for part in ("$bastion_auth_host", "$portal_client_real_ip", "$bastion_auth_cookie"):
        assert part in key
    assert any(d.startswith("proxy_set_header Cookie $bastion_auth_cookie") for d in directives)
    # Opt-in only (X-Accel-Expires): no blanket validity, no stale/lock.
    assert not any(d.startswith("proxy_cache_valid") for d in directives)
    assert not any(d.startswith("proxy_cache_use_stale") for d in directives)
    assert not any(d.startswith("proxy_cache_lock") for d in directives)
    assert not any(d.startswith("proxy_ignore_headers") for d in directives)
    assert "proxy_cache_bypass $bastion_auth_cache_skip;" in directives
    assert "proxy_no_cache $bastion_auth_cache_skip;" in directives
    main = (root / "docker/nginx/nginx.conf").read_text(encoding="utf-8")
    assert "keys_zone=subdomain_auth:" in main
    assert "/var/cache/nginx/subdomain-auth" in main
    assert "map $request_uri $bastion_auth_cache_skip" in main


# --- Auth boundary hardening -------------------------------------------------


def _teleport_with_bypass(db_session) -> App:
    import json

    app = _app(db_session, slug="teleport")
    app.m2m_bypass_paths = json.dumps(["/webapi/find", "/webapi/host/"])
    db_session.add(app)
    db_session.commit()
    return app


@respx.mock
def test_subdomain_auth_m2m_bypass_refuses_path_traversal(client, db_session):
    """nginx routes on the normalized URI: a raw ``../`` must not skip SSO."""
    _override_settings(client, _settings())
    _realm(db_session)
    _teleport_with_bypass(db_session)
    respx.get(OIDC_URL).mock(return_value=Response(401))

    for uri in (
        "/webapi/host/../../web/",
        "/webapi/host/%2e%2e/%2e%2e/web/",
        "/webapi/host/..%2f..%2fweb/",
        "/webapi/host/..;/web/",
        "/webapi/host/%252e%252e/web/",
    ):
        resp = client.get(
            "/internal/subdomain-auth",
            headers={**_auth_headers("teleport.example.com"), "X-Original-URI": uri},
        )
        assert resp.status_code == 401, uri
        assert resp.headers.get("x-auth-source") != "m2m-path-bypass", uri

    # The declared prefix itself still bypasses.
    resp = client.get(
        "/internal/subdomain-auth",
        headers={
            **_auth_headers("teleport.example.com"),
            "X-Original-URI": "/webapi/host/abc/token?x=%2F..",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "m2m-path-bypass"


@respx.mock
def test_subdomain_auth_denials_are_audited_once_per_window(client, db_session):
    """Denied subrequests are not cached: no audit row per request."""
    _override_settings(client, _settings())
    _realm(db_session)
    _app(db_session)
    respx.get(OIDC_URL).mock(return_value=_oidc_ok())

    for _ in range(3):
        resp = client.get("/internal/subdomain-auth", headers=_auth_headers())
        assert resp.status_code == 401
        assert resp.headers.get("x-auth-error") == "access_denied_no_grant"

    rows = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "access_denied_no_grant")
        .count()
    )
    assert rows == 1


@respx.mock
def test_subdomain_auth_survives_non_latin1_identity_from_oauth2_proxy(
    client, db_session
):
    """A group or username outside latin-1 used to answer 500 on every request."""
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    _grant_launch(db_session, app)
    respx.get(OIDC_URL).mock(
        return_value=Response(
            202,
            headers=[
                (b"X-Auth-Request-User", KC_USER.encode()),
                (b"X-Auth-Request-Email", b"alice@example.com"),
                (b"X-Auth-Request-Preferred-Username", "Łukasz".encode()),
                (b"X-Auth-Request-Groups", "ops,Zespół".encode()),
            ],
        )
    )

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-source") == "oidc"
    assert resp.headers.get("x-auth-groups") == "ops"
    assert resp.headers.get("x-auth-email") == "alice@example.com"
    assert resp.headers.get("x-auth-preferred-username") == "alice@example.com"


@respx.mock
def test_subdomain_auth_username_upn_is_forwarded_as_email(client, db_session):
    """Accounts come from the AD: a UPN username stands in for a missing e-mail."""
    _override_settings(client, _settings())
    _realm(db_session)
    app = _app(db_session)
    _grant_launch(db_session, app)
    respx.get(OIDC_URL).mock(
        return_value=Response(
            202,
            headers={
                "X-Auth-Request-User": KC_USER,
                "X-Auth-Request-Preferred-Username": "alice@corp.example",
            },
        )
    )

    resp = client.get("/internal/subdomain-auth", headers=_auth_headers())
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-email") == "alice@corp.example"
    assert resp.headers.get("x-auth-request-email") == "alice@corp.example"


def _native_token(db_session, **claims) -> str:
    from app.auth.oidc_bff import issue_oidc_session

    token, _jti = issue_oidc_session(
        db_session,
        sub=KC_USER,
        realm="example-corp",
        secret=OIDC_SECRET,
        max_age=3600,
        **claims,
    )
    db_session.commit()
    return token


@respx.mock
def test_portal_auth_native_session_filters_unsafe_claims(client, db_session):
    """Native session: unsafe group names dropped, UPN stands in for the e-mail."""
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    token = _native_token(
        db_session,
        username="alice@corp.example",
        groups=("ops", "Zespół", "x,portal-admins"),
    )
    respx.get(OIDC_URL).mock(return_value=Response(401))

    _override_settings(client, _native_settings())
    resp = client.get("/internal/oauth2-auth", headers={"Cookie": f"{COOKIE}={token}"})
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-request-user") == KC_USER
    assert resp.headers.get("x-auth-request-realm") == "example-corp"
    assert resp.headers.get("x-auth-request-groups") == "ops"
    assert resp.headers.get("x-auth-request-preferred-username") == "alice@corp.example"
    assert resp.headers.get("x-auth-request-email") == "alice@corp.example"


@respx.mock
def test_portal_auth_native_session_survives_non_latin1_username(client, db_session):
    realm = _realm(db_session)
    realm.oidc_native_session_enabled = True
    db_session.commit()
    token = _native_token(
        db_session, username="Łukasz", email="lukasz@example.com", groups=("ops",)
    )
    respx.get(OIDC_URL).mock(return_value=Response(401))

    _override_settings(client, _native_settings())
    resp = client.get("/internal/oauth2-auth", headers={"Cookie": f"{COOKIE}={token}"})
    assert resp.status_code == 200
    assert resp.headers.get("x-auth-request-email") == "lukasz@example.com"
    assert resp.headers.get("x-auth-request-preferred-username") is None
