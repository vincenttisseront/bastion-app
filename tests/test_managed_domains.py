"""Multi-domain publication: managed domains, publication form, ACME manifest."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.acme.certificate_domain_service import (
    PROVIDER_DNS,
    PROVIDER_HTTP,
    get_certificate_domain,
    resolve_provider_for_domain,
    set_provider_type,
)
from app.bastion.acme_domains_export import (
    _enrich_manifest_providers,
    build_acme_domains_manifest,
    write_acme_domains_export,
)
from app.bastion.nginx_known_hosts_export import collect_known_hostnames
from app.bastion.nginx_public_proxy_export import generate_public_proxy_apps_nginx
from app.bastion.pending_host_service import managed_domain_suffixes
from app.managed_domain_service import (
    ManagedDomainError,
    acme_hint_for_fqdn,
    apps_by_domain,
    compose_public_fqdn,
    create_managed_domain,
    default_domain_name,
    delete_managed_domain,
    enabled_domain_names,
    ensure_default_managed_domain,
    list_managed_domains,
    normalize_domain,
    set_default_managed_domain,
    split_public_fqdn,
    update_managed_domain,
)
from app.models import App, ManagedDomain
from app.sso_settings import Settings, get_settings

ADMIN = {"X-Email": "admin@example.com", "X-Groups": "portal-admins"}
ZONE = "0123456789abcdef0123456789abcdef"
REPO_ROOT = Path(__file__).resolve().parents[1]


def _settings(tmp_path: Path, portal: str = "portal.example.net") -> Settings:
    get_settings.cache_clear()
    return Settings(
        portal_domain=portal,
        sso_portal_default_realm_slug="example-corp",
        exports_dir=str(tmp_path / "exports"),
        portal_data_dir=str(tmp_path / "data"),
        vault_portal_internal_token="test-secret",
    )  # type: ignore[call-arg]


def _public_app(db, slug: str, fqdn: str, mode: str = "public_proxy") -> App:
    app = App(
        slug=slug,
        label=slug.title(),
        upstream_url="http://10.0.0.10:8080/",
        access_mode=mode,
        public_fqdn=fqdn,
        enabled=True,
    )
    db.add(app)
    db.commit()
    return app


def _secondary(db, settings, name: str = "example.org", **kw) -> ManagedDomain:
    return create_managed_domain(
        db,
        settings,
        domain=name,
        challenge=kw.get("challenge", "dns-01"),
        cf_zone_id=kw.get("cf_zone_id", ZONE),
        actor="admin@example.com",
    )


# --- normalisation ----------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("example.org", "example.org"),
        ("  Example.ORG. ", "example.org"),
        ("sub.example.co.uk", "sub.example.co.uk"),
    ],
)
def test_normalize_domain_ok(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "example", "*.example.org", "https://example.org", "example.org/x", "10.0.0.10", "-bad.example.org"],
)
def test_normalize_domain_rejects(raw):
    with pytest.raises(ManagedDomainError):
        normalize_domain(raw)


def test_default_domain_name_from_portal():
    assert default_domain_name("portal.example.net") == "example.net"
    assert default_domain_name("example.net") == "example.net"
    # Placeholders / localhost never create a default (fresh installs).
    assert default_domain_name("portal.example.com") is None
    assert default_domain_name("localhost") is None


# --- default domain + backward compatibility --------------------------------


def test_default_domain_created_lazily_with_legacy_acme(db_session, tmp_path):
    settings = _settings(tmp_path)
    row = ensure_default_managed_domain(db_session, settings)
    assert row is not None
    assert (row.domain, row.is_default, row.challenge, row.cf_zone_id) == (
        "example.net",
        True,
        "auto",
        "",
    )
    # Idempotent.
    assert ensure_default_managed_domain(db_session, settings).id == row.id
    assert db_session.query(ManagedDomain).count() == 1


def test_existing_apps_unchanged_and_attached_by_suffix(db_session, tmp_path):
    settings = _settings(tmp_path)
    legacy = _public_app(db_session, "status", "status.example.net")
    other = _public_app(db_session, "free", "app.elsewhere.test")
    domains = list_managed_domains(db_session, settings)
    grouped = apps_by_domain(db_session, domains)
    assert [a.slug for a in grouped[domains[0].id]] == ["status"]
    db_session.refresh(legacy)
    db_session.refresh(other)
    assert legacy.public_fqdn == "status.example.net"
    assert other.public_fqdn == "app.elsewhere.test"


def test_default_domain_manifest_keeps_global_zone(db_session, tmp_path):
    """Default domain without its own zone → no cf_zone_id key (legacy env)."""
    settings = _settings(tmp_path)
    ensure_default_managed_domain(db_session, settings)
    _public_app(db_session, "status", "status.example.net")
    manifest = _enrich_manifest_providers(
        db_session, settings, build_acme_domains_manifest(db_session, settings)
    )
    entry = next(d for d in manifest["domains"] if d["fqdn"] == "status.example.net")
    assert entry["managed_domain"] == "example.net"
    assert "cf_zone_id" not in entry


# --- secondary domain -------------------------------------------------------


def test_secondary_domain_requires_explicit_challenge_and_zone(db_session, tmp_path):
    settings = _settings(tmp_path)
    with pytest.raises(ManagedDomainError, match="DNS-01 ou HTTP-01"):
        _secondary(db_session, settings, challenge="auto")
    with pytest.raises(ManagedDomainError, match="Zone ID"):
        _secondary(db_session, settings, cf_zone_id="")
    with pytest.raises(ManagedDomainError, match="hexadécimaux"):
        _secondary(db_session, settings, cf_zone_id="not-a-zone")
    row = _secondary(db_session, settings)
    assert (row.is_default, row.challenge, row.cf_zone_id) == (False, "dns-01", ZONE)
    with pytest.raises(ManagedDomainError, match="existe déjà"):
        _secondary(db_session, settings)
    # HTTP-01 secondary needs no zone.
    http = _secondary(db_session, settings, "example.info", challenge="http-01", cf_zone_id="")
    assert http.challenge == "http-01"
    assert enabled_domain_names(db_session) == ["example.net", "example.info", "example.org"]


def test_compose_and_split_public_fqdn(db_session, tmp_path):
    settings = _settings(tmp_path)
    _secondary(db_session, settings)
    domains = list_managed_domains(db_session, settings, enabled_only=True)
    assert compose_public_fqdn("app", "example.org", domains) == ("app.example.org", None)
    assert compose_public_fqdn("App.Example.org", "example.org", domains) == (
        "app.example.org",
        None,
    )
    assert compose_public_fqdn("a.b", "example.org", domains) == ("a.b.example.org", None)
    assert compose_public_fqdn("bad_host", "example.org", domains)[1]
    assert compose_public_fqdn("example.org", "example.org", domains)[1]
    assert compose_public_fqdn("app", "unknown.test", domains)[1]
    # Empty domain = legacy free FQDN.
    assert compose_public_fqdn("app.free.test", "", domains) == ("app.free.test", None)
    assert split_public_fqdn("app.example.org", domains) == ("app", "example.org")
    assert split_public_fqdn("www.status.example.net", domains) == (
        "www.status",
        "example.net",
    )
    assert split_public_fqdn("app.free.test", domains) == ("app.free.test", "")


def test_secondary_manifest_carries_zone_and_provider(db_session, tmp_path):
    settings = _settings(tmp_path)
    _secondary(db_session, settings)
    _public_app(db_session, "shop", "shop.example.org")
    path = write_acme_domains_export(db_session, settings)
    import json

    manifest = json.loads(path.read_text(encoding="utf-8"))
    entry = next(d for d in manifest["domains"] if d["fqdn"] == "shop.example.org")
    assert entry["family"] == "public_proxy"
    assert entry["provider"] == PROVIDER_DNS
    assert entry["challenge"] == "dns-01"
    assert entry["managed_domain"] == "example.org"
    assert entry["cf_zone_id"] == ZONE


def test_secondary_http01_drives_provider(db_session, tmp_path):
    settings = _settings(tmp_path)
    _secondary(db_session, settings, challenge="http-01", cf_zone_id="")
    assert (
        resolve_provider_for_domain(db_session, settings, "shop.example.org")
        == PROVIDER_HTTP
    )
    hint = acme_hint_for_fqdn(db_session, "shop.example.org")
    assert hint is not None and hint.challenge == "http-01"


def test_challenge_change_retargets_existing_certificates(db_session, tmp_path):
    settings = _settings(tmp_path)
    row = _secondary(db_session, settings)
    set_provider_type(db_session, "shop.example.org", PROVIDER_DNS)
    set_provider_type(db_session, "status.example.net", PROVIDER_DNS)
    update_managed_domain(
        db_session,
        settings,
        row.id,
        challenge="http-01",
        cf_zone_id="",
        enabled=True,
        actor="admin@example.com",
    )
    assert get_certificate_domain(db_session, "shop.example.org").provider_type == PROVIDER_HTTP
    # Other domains untouched.
    assert get_certificate_domain(db_session, "status.example.net").provider_type == PROVIDER_DNS


def test_delete_and_disable_guards(db_session, tmp_path):
    settings = _settings(tmp_path)
    row = _secondary(db_session, settings)
    default = ensure_default_managed_domain(db_session, settings)
    with pytest.raises(ManagedDomainError, match="par défaut"):
        delete_managed_domain(db_session, settings, default.id, actor="a")
    with pytest.raises(ManagedDomainError, match="par défaut"):
        update_managed_domain(
            db_session, settings, default.id, challenge="auto", cf_zone_id="",
            enabled=False, actor="a",
        )
    app = _public_app(db_session, "shop", "shop.example.org")
    with pytest.raises(ManagedDomainError, match="applications"):
        delete_managed_domain(db_session, settings, row.id, actor="a")
    with pytest.raises(ManagedDomainError, match="applications"):
        update_managed_domain(
            db_session, settings, row.id, challenge="dns-01", cf_zone_id=ZONE,
            enabled=False, actor="a",
        )
    db_session.delete(app)
    db_session.commit()
    assert delete_managed_domain(db_session, settings, row.id, actor="a") == "example.org"


def test_set_default_switches_flag(db_session, tmp_path):
    settings = _settings(tmp_path)
    row = _secondary(db_session, settings)
    set_default_managed_domain(db_session, settings, row.id, actor="a")
    defaults = db_session.query(ManagedDomain).filter_by(is_default=True).all()
    assert [d.domain for d in defaults] == ["example.org"]


def test_managed_suffixes_include_secondary_domains(db_session, tmp_path):
    settings = _settings(tmp_path)
    _secondary(db_session, settings)
    suffixes = managed_domain_suffixes(
        portal_domain="portal.example.net",
        domains=enabled_domain_names(db_session),
    )
    assert "example.org" in suffixes
    assert "example.net" in suffixes


def test_public_proxy_nginx_and_known_hosts_on_secondary(db_session, tmp_path):
    settings = _settings(tmp_path)
    _secondary(db_session, settings)
    _public_app(db_session, "shop", "shop.example.org")
    conf = generate_public_proxy_apps_nginx(db_session)
    assert "server_name shop.example.org;" in conf
    assert "auth_request" not in conf
    assert "shop.example.org" in collect_known_hostnames(db_session, settings)


# --- admin routes -----------------------------------------------------------


def test_admin_domains_page_and_create(client, db_session):
    resp = client.get("/admin/domains", headers=ADMIN)
    assert resp.status_code == 200
    assert 'action="/admin/domains"' in resp.text
    assert 'href="/admin/domains"' in resp.text  # sidebar
    resp = client.post(
        "/admin/domains",
        data={"domain": "example.org", "challenge": "dns-01", "cf_zone_id": ZONE},
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.expire_all()
    row = db_session.query(ManagedDomain).filter_by(domain="example.org").one()
    # Test portal is localhost → no implicit default, first row becomes default.
    assert row.is_default is True
    page = client.get("/admin/domains", headers=ADMIN)
    assert "example.org" in page.text


def test_admin_domains_create_invalid_flashes_error(client, db_session):
    resp = client.post(
        "/admin/domains",
        data={"domain": "https://bad", "challenge": "dns-01", "cf_zone_id": ""},
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert db_session.query(ManagedDomain).count() == 0


def _seed_two_domains(db_session):
    db_session.add_all(
        [
            ManagedDomain(domain="example.net", is_default=True, challenge="auto"),
            ManagedDomain(domain="example.org", challenge="dns-01", cf_zone_id=ZONE),
        ]
    )
    db_session.commit()


def test_create_app_public_proxy_on_secondary_domain(client, db_session):
    _seed_two_domains(db_session)
    form = client.get("/admin/apps/create", headers=ADMIN)
    assert form.status_code == 200
    assert 'name="public_domain"' in form.text
    assert '<option value="example.net" selected' in form.text
    resp = client.post(
        "/admin/apps/create",
        data={
            "slug": "shop",
            "label": "Shop",
            "upstream_url": "http://10.0.0.10:8080/",
            "access_mode": "public_proxy",
            "public_fqdn": "shop",
            "public_domain": "example.org",
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302, resp.text[:500]
    db_session.expire_all()
    app = db_session.query(App).filter_by(slug="shop").one()
    assert app.public_fqdn == "shop.example.org"
    edit = client.get("/admin/apps/shop/edit", headers=ADMIN)
    assert '<option value="example.org" selected' in edit.text
    assert 'value="shop"' in edit.text


def test_create_app_rejects_invalid_host(client, db_session):
    _seed_two_domains(db_session)
    resp = client.post(
        "/admin/apps/create",
        data={
            "slug": "shop",
            "label": "Shop",
            "upstream_url": "http://10.0.0.10:8080/",
            "access_mode": "public_proxy",
            "public_fqdn": "bad_host",
            "public_domain": "example.org",
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 200
    assert "Nom d’hôte invalide" in resp.text
    assert db_session.query(App).filter_by(slug="shop").first() is None


def test_create_app_legacy_free_fqdn_still_works(client, db_session):
    """Without public_domain (old clients / « Autre ») the FQDN is taken as-is."""
    _seed_two_domains(db_session)
    resp = client.post(
        "/admin/apps/create",
        data={
            "slug": "free",
            "label": "Free",
            "upstream_url": "http://10.0.0.10:8080/",
            "access_mode": "public_proxy",
            "public_fqdn": "app.elsewhere.test",
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.expire_all()
    assert db_session.query(App).filter_by(slug="free").one().public_fqdn == "app.elsewhere.test"


# --- reconcile-certs.sh (sidecar) -------------------------------------------


@pytest.mark.parametrize(
    "rel", ["docker/acme/reconcile-certs.sh", "deploy/docker/acme/reconcile-certs.sh"]
)
def test_reconcile_script_uses_per_domain_zone_and_keeps_http01(rel):
    text = (REPO_ROOT / rel).read_text(encoding="utf-8")
    # acme.sh image ships jq, not python3 → jq parser must honour provider + zone.
    assert "command -v jq" in text
    assert 'opt("cf_zone_id")' in text
    assert "use_zone_for" in text
    # Prune keeps every manifest FQDN (HTTP-01 certs share the volume).
    assert 'grep -qxF "$base" "$ALL"' in text
    assert (REPO_ROOT / "docker/acme/reconcile-certs.sh").read_text(
        encoding="utf-8"
    ).replace("\r\n", "\n") == text.replace("\r\n", "\n")
