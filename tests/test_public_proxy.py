"""public_proxy access mode — catalogue exclusion, validation, nginx export."""

from __future__ import annotations

from types import SimpleNamespace

from app.access_modes import (
    app_launch_url,
    is_user_catalogue_mode,
    normalize_access_mode,
    validate_app_access_fields,
)
from app.admin.export import export_app_catalogue_files, generate_nginx_apps_conf
from app.bastion.nginx_public_proxy_export import (
    generate_public_proxy_apps_nginx,
    generate_public_proxy_server_block,
    iter_public_proxy_apps,
    write_public_proxy_apps_exports,
)
from app.bastion.nginx_subdomain_export import generate_subdomain_apps_nginx
from app.models import AccessGrant, App
from app.rbac.effective_access_service import get_effective_apps_for_user
from app.sso_settings import Settings


def _settings(**kwargs) -> Settings:
    base = {
        "portal_domain": "portal.example.com",
        "sso_portal_default_realm_slug": "example-corp",
        "exports_dir": "data/test-exports",
    }
    base.update(kwargs)
    return Settings(**base)  # type: ignore[arg-type]


def test_normalize_public_proxy():
    assert normalize_access_mode("public_proxy") == "public_proxy"
    assert is_user_catalogue_mode("public_proxy") is False
    assert is_user_catalogue_mode("sso_gate") is True


def test_validate_public_proxy_requires_fqdn():
    errors = validate_app_access_fields("public_proxy", "http://127.0.0.1:8080", None)
    assert "public_fqdn" in errors
    ok = validate_app_access_fields(
        "public_proxy", "http://127.0.0.1:8080", "status.example.com"
    )
    assert ok == {}


def test_app_launch_url_public_proxy():
    app = SimpleNamespace(
        access_mode="public_proxy",
        upstream_url="http://10.20.0.120:8080/",
        public_fqdn="status.example.com",
        slug="status",
        robotic_driver=None,
    )
    assert app_launch_url(app) == "https://status.example.com"


def test_effective_apps_excludes_public_proxy_even_with_grants(db_session):
    pub = App(
        slug="status",
        label="Status",
        upstream_url="http://10.20.0.120:8080/",
        access_mode="public_proxy",
        public_fqdn="status.example.com",
        enabled=True,
    )
    wiki = App(
        slug="wiki",
        label="Wiki",
        upstream_url="https://wiki.example.fr/",
        access_mode="sso_gate",
        enabled=True,
    )
    db_session.add_all([pub, wiki])
    db_session.flush()
    db_session.add(
        AccessGrant(
            subject_type="user",
            keycloak_user_id="kc-admin",
            resource_type="application",
            application_id=pub.id,
            access_level="manage",
            granted_by="test",
        )
    )
    db_session.add(
        AccessGrant(
            subject_type="user",
            keycloak_user_id="kc-admin",
            resource_type="application",
            application_id=wiki.id,
            access_level="launch",
            granted_by="test",
        )
    )
    db_session.commit()

    apps = get_effective_apps_for_user(
        db_session, keycloak_user_id="kc-admin", group_names=[]
    )
    assert [e.app.slug for e in apps] == ["wiki"]


def test_public_proxy_rate_limit(db_session):
    for slug in ("status", "mcp"):
        db_session.add(
            App(
                slug=slug,
                label=slug.title(),
                upstream_url="http://10.20.0.120:8080/",
                access_mode="public_proxy",
                public_fqdn=f"{slug}.example.com",
                enabled=True,
            )
        )
    db_session.commit()

    conf = generate_public_proxy_apps_nginx(db_session, _settings())
    # One zone for the whole file, one server-level limit per vhost.
    zone = "limit_req_zone $binary_remote_addr zone=bastion_public_proxy:10m rate=20r/s;"
    assert conf.count("limit_req_zone") == 1 and zone in conf
    assert conf.index(zone) < conf.index("server {")
    assert conf.count("limit_req zone=bastion_public_proxy burst=100 nodelay;") == 2
    for server in conf.split("server {")[1:]:
        assert server.index("limit_req zone=") < server.index("\n    location ")

    custom = generate_public_proxy_apps_nginx(
        db_session,
        _settings(public_proxy_rate_limit_rps=5, public_proxy_rate_limit_burst=10),
    )
    assert "rate=5r/s;" in custom and "burst=10 nodelay;" in custom

    off = generate_public_proxy_apps_nginx(
        db_session, _settings(public_proxy_rate_limit_rps=0)
    )
    assert "limit_req" not in off


def test_public_proxy_nginx_has_no_auth(db_session, tmp_path):
    db_session.add(
        App(
            slug="status",
            label="Status",
            upstream_url="http://10.20.0.120:8080/",
            access_mode="public_proxy",
            public_fqdn="status.example.com",
            enabled=True,
        )
    )
    db_session.add(
        App(
            slug="doli",
            label="ERP",
            upstream_url="https://10.0.0.5/",
            access_mode="subdomain_proxy",
            public_fqdn="erp.example.com",
            enabled=True,
        )
    )
    db_session.commit()

    block = generate_public_proxy_server_block(
        App(
            slug="status",
            label="Status",
            upstream_url="http://10.20.0.120:8080/",
            access_mode="public_proxy",
            public_fqdn="status.example.com",
        )
    )
    assert "server_name status.example.com;" in block
    assert "include /etc/nginx/snippets/modsecurity-public.conf;" in block
    healthz = block.split("location = /healthz {", 1)[1].split("}", 1)[0]
    assert "modsecurity off;" in healthz
    assert "proxy_set_header Upgrade $http_upgrade;" in block
    assert "proxy_set_header Connection $connection_upgrade;" in block
    assert 'proxy_set_header Connection "upgrade";' in block
    assert "proxy_buffering off;" in block
    assert "connect/ws" in block
    for needle in (
        "auth_request",
        "oauth2",
        "internal/subdomain-auth",
        "internal/oauth2-auth",
        "error_page 401",
        "subdomain_auth_common",
    ):
        assert needle not in block

    https_block = generate_public_proxy_server_block(
        App(
            slug="teleport",
            label="Teleport",
            upstream_url="https://10.0.31.103/",
            access_mode="public_proxy",
            public_fqdn="teleport.example.com",
        )
    )
    assert "proxy_ssl_verify off;" in https_block
    assert "proxy_ssl_server_name on;" in https_block

    conf = generate_public_proxy_apps_nginx(db_session)
    for needle in (
        "auth_request",
        "oauth2",
        "internal/subdomain-auth",
        "internal/oauth2-auth",
    ):
        assert conf.count(needle) == 0

    # Regression: subdomain_proxy export still has auth
    sub_conf = generate_subdomain_apps_nginx(db_session, _settings())
    assert "auth_request /internal/subdomain-auth;" in sub_conf
    assert "status.example.com" not in sub_conf

    # portal-apps snippet points to dedicated file, no location for public_proxy
    portal = generate_nginx_apps_conf(db_session)
    assert "public_proxy" in portal
    assert "location /proxy/status/" not in portal

    settings = _settings(exports_dir=str(tmp_path))
    paths = write_public_proxy_apps_exports(db_session, settings)
    written = (tmp_path / "nginx-public-proxy-apps.conf").read_text(encoding="utf-8")
    assert written.count("auth_request") == 0
    assert "nginx_public_proxy_apps_conf" in paths

    all_paths = export_app_catalogue_files(db_session, settings)
    assert "nginx_public_proxy_apps_conf" in all_paths
    assert "nginx_subdomain_apps_conf" in all_paths


def test_iter_public_proxy_apps_filters(db_session):
    db_session.add_all(
        [
            App(
                slug="wiki",
                label="Wiki",
                upstream_url="https://wiki.example/",
                access_mode="sso_gate",
                enabled=True,
            ),
            App(
                slug="status",
                label="Status",
                upstream_url="http://10.0.0.1/",
                access_mode="public_proxy",
                public_fqdn="status.example.fr",
                enabled=True,
            ),
            App(
                slug="off",
                label="Off",
                upstream_url="http://10.0.0.2/",
                access_mode="public_proxy",
                public_fqdn="off.example.fr",
                enabled=False,
            ),
        ]
    )
    db_session.commit()
    assert [a.slug for a in iter_public_proxy_apps(db_session)] == ["status"]


def test_public_proxy_sso_gated_admin_path():
    """sso_gated_paths carves an SSO-gated location out of an otherwise-public vhost."""
    app = App(
        slug="ar-systems-site",
        label="AR Systems — Vitrine",
        upstream_url="http://10.20.0.50:8080/",
        access_mode="public_proxy",
        public_fqdn="www.ar-systems.fr",
        sso_gated_paths='["/admin/"]',
    )
    block = generate_public_proxy_server_block(app, _settings())

    # The rest of the site stays public — location / is still auth-free.
    public_section = block.split("location / {", 1)[1].split("@portal_redirect", 1)[0]
    assert "auth_request" not in public_section

    # /admin/ (prefix) and bare /admin are both gated — no fail-open gap.
    assert "location ^~ /admin/ {" in block
    assert "location = /admin {" in block
    assert block.count("auth_request /internal/subdomain-auth;") == 2
    assert "include /etc/nginx/snippets/subdomain_auth_common.conf;" in block
    assert "location = /.bastion/session-cookies {" in block
    assert "location = /.bastion/sso-session-mirror {" in block
    assert "@portal_redirect_ar-systems-site" in block
    assert 'set $bastion_vhost_fqdn "www.ar-systems.fr";' in block
    for needle in ("X-Auth-Email", "X-Auth-Preferred-Username", "X-Remote-User"):
        assert needle in block


def test_public_proxy_sso_gated_secret_forwarded():
    """sso_gated_secret_encrypted → X-Bastion-Secret on gated locations only."""
    from app.secret_crypto import encrypt_secret

    settings = _settings(portal_secret_encryption_key="test-rotation-key-for-pytest-only")
    app = App(
        slug="ar-systems-site",
        label="AR Systems — Vitrine",
        upstream_url="http://10.20.0.50:8080/",
        access_mode="public_proxy",
        public_fqdn="www.ar-systems.fr",
        sso_gated_paths='["/admin/"]',
        sso_gated_secret_encrypted=encrypt_secret("s3cr3t", settings),
    )
    block = generate_public_proxy_server_block(app, settings)

    assert 'proxy_set_header X-Bastion-Secret "s3cr3t";' in block
    # Only inside the gated locations, never on the public location /.
    public_section = block.split("location / {", 1)[1].split("@portal_redirect", 1)[0]
    assert "X-Bastion-Secret" not in public_section


def test_public_proxy_sso_gated_no_secret_no_header():
    """No sso_gated_secret_encrypted → no X-Bastion-Secret line at all."""
    app = App(
        slug="ar-systems-site",
        label="AR Systems — Vitrine",
        upstream_url="http://10.20.0.50:8080/",
        access_mode="public_proxy",
        public_fqdn="www.ar-systems.fr",
        sso_gated_paths='["/admin/"]',
    )
    block = generate_public_proxy_server_block(app, _settings())
    assert "X-Bastion-Secret" not in block


def test_public_proxy_without_gated_paths_still_auth_free():
    """No sso_gated_paths → byte-for-byte the old unauthenticated behaviour."""
    app = App(
        slug="status",
        label="Status",
        upstream_url="http://10.20.0.120:8080/",
        access_mode="public_proxy",
        public_fqdn="status.example.com",
    )
    block = generate_public_proxy_server_block(app)
    for needle in ("auth_request", "subdomain_auth_common", "portal_redirect", "@app_"):
        assert needle not in block
