"""Per-domain ACME configuration: inheritance, secrets, manifest, renew, admin."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.acme import renew_service
from app.acme.certificate_domain_service import PROVIDER_HTTP, set_provider_type
from app.acme.settings_service import (
    ensure_acme_settings,
    trigger_reconcile,
    update_acme_settings,
    write_acme_runtime_env,
)
from app.bastion.acme_domains_export import write_acme_domains_export
from app.managed_domain_service import (
    SOURCE_DOMAIN,
    SOURCE_GLOBAL,
    SOURCE_NONE,
    ManagedDomainError,
    any_acme_enabled,
    create_managed_domain,
    effective_acme_config,
    effective_acme_for_fqdn,
    ensure_default_managed_domain,
    normalize_acme_enabled,
    update_managed_domain_acme,
)
from app.models import App, AuditLog, ManagedDomain
from app.sso_settings import Settings, get_settings

ADMIN = {"X-Email": "admin@example.com", "X-Groups": "portal-admins"}
ZONE = "0123456789abcdef0123456789abcdef"
ZONE2 = "fedcba9876543210fedcba9876543210"
ACCOUNT = "11111111111111111111111111111111"
GLOBAL_ACCOUNT = "22222222222222222222222222222222"
OWN_TOKEN = "own-domain-token-example"
GLOBAL_TOKEN = "global-token-example"


def _settings(tmp_path: Path) -> Settings:
    get_settings.cache_clear()
    return Settings(
        portal_domain="portal.example.net",
        sso_portal_default_realm_slug="example-corp",
        exports_dir=str(tmp_path / "exports"),
        portal_data_dir=str(tmp_path / "data"),
        vault_portal_internal_token="test-secret",
    )  # type: ignore[call-arg]


def _global(db, settings, *, enabled=True, ca="letsencrypt", token=GLOBAL_TOKEN):
    update_acme_settings(
        db,
        settings,
        enabled=enabled,
        dns_api="dns_cf",
        acme_ca=ca,
        cf_account_id=GLOBAL_ACCOUNT,
        cf_zone_id=ZONE,
        cf_token=token,
        clear_cf_token=False,
        actor="admin@example.com",
    )


def _secondary(db, settings, name="example.org", challenge="dns-01", zone=ZONE2):
    return create_managed_domain(
        db,
        settings,
        domain=name,
        challenge=challenge,
        cf_zone_id=zone,
        actor="admin@example.com",
    )


def _configure(db, settings, row, **kw):
    params = {
        "challenge": row.challenge,
        "acme_enabled": "inherit",
        "acme_ca": "",
        "cf_zone_id": row.cf_zone_id,
        "cf_account_id": "",
        "cf_token": None,
        "clear_cf_token": False,
        "actor": "admin@example.com",
    }
    params.update(kw)
    return update_managed_domain_acme(db, settings, row.id, **params)


def _public_app(db, slug, fqdn):
    db.add(
        App(
            slug=slug,
            label=slug.title(),
            upstream_url="http://10.0.0.10:8080/",
            access_mode="public_proxy",
            public_fqdn=fqdn,
            enabled=True,
        )
    )
    db.commit()


def _manifest(settings) -> dict:
    path = Path(settings.exports_dir) / "acme-domains.json"
    return {d["fqdn"]: d for d in json.loads(path.read_text(encoding="utf-8"))["domains"]}


# --- inheritance --------------------------------------------------------------


def test_default_domain_inherits_everything(db_session, tmp_path):
    settings = _settings(tmp_path)
    _global(db_session, settings, ca="letsencrypt_test")
    default = ensure_default_managed_domain(db_session, settings)
    eff = effective_acme_config(db_session, settings, default)
    assert (eff.enabled, eff.enabled_source) == (True, SOURCE_GLOBAL)
    assert (eff.acme_ca, eff.acme_ca_source) == ("letsencrypt_test", SOURCE_GLOBAL)
    assert (eff.cf_zone_id, eff.cf_zone_source) == (ZONE, SOURCE_GLOBAL)
    assert (eff.cf_account_id, eff.cf_account_source) == (GLOBAL_ACCOUNT, SOURCE_GLOBAL)
    assert (eff.token_configured, eff.token_source) == (True, SOURCE_GLOBAL)


def test_secondary_domain_never_inherits_global_zone(db_session, tmp_path):
    settings = _settings(tmp_path)
    _global(db_session, settings)
    row = _secondary(db_session, settings, challenge="http-01", zone="")
    eff = effective_acme_config(db_session, settings, row)
    assert (eff.cf_zone_id, eff.cf_zone_source) == ("", SOURCE_NONE)


def test_own_token_overrides_and_drops_global_account(db_session, tmp_path):
    settings = _settings(tmp_path)
    _global(db_session, settings)
    row = _secondary(db_session, settings)
    _configure(
        db_session, settings, row,
        acme_enabled="off", acme_ca="letsencrypt_test", cf_token=OWN_TOKEN,
    )
    eff = effective_acme_config(db_session, settings, row)
    assert (eff.enabled, eff.enabled_source) == (False, SOURCE_DOMAIN)
    assert (eff.acme_ca, eff.acme_ca_source) == ("letsencrypt_test", SOURCE_DOMAIN)
    assert (eff.token_configured, eff.token_source) == (True, SOURCE_DOMAIN)
    # Own token = other Cloudflare account: the global account must not leak in.
    assert (eff.cf_account_id, eff.cf_account_source) == ("", SOURCE_NONE)
    _configure(db_session, settings, row, cf_account_id=ACCOUNT.upper())
    eff = effective_acme_config(db_session, settings, row)
    assert (eff.cf_account_id, eff.cf_account_source) == (ACCOUNT, SOURCE_DOMAIN)


def test_normalize_acme_enabled():
    assert normalize_acme_enabled("inherit") is None
    assert normalize_acme_enabled("on") is True
    assert normalize_acme_enabled("off") is False
    with pytest.raises(ManagedDomainError):
        normalize_acme_enabled("maybe")


# --- update: validation, secrets, audit ---------------------------------------


def test_update_acme_stores_token_encrypted_and_audits_without_it(db_session, tmp_path):
    settings = _settings(tmp_path)
    row = _secondary(db_session, settings)
    _configure(db_session, settings, row, cf_token=OWN_TOKEN, cf_account_id=ACCOUNT)
    db_session.refresh(row)
    assert row.cf_token_encrypted and OWN_TOKEN not in row.cf_token_encrypted
    audit = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "acme.managed_domain_updated")
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert audit is not None
    assert OWN_TOKEN not in json.dumps(audit.details, default=str)
    _configure(db_session, settings, row, clear_cf_token=True)
    db_session.refresh(row)
    assert row.cf_token_encrypted is None


@pytest.mark.parametrize(
    "kw",
    [
        {"acme_ca": "zerossl"},
        {"cf_account_id": "not-hex"},
        {"challenge": "dns-01", "cf_zone_id": ""},
        {"challenge": "auto"},
    ],
)
def test_update_acme_rejects_invalid(db_session, tmp_path, kw):
    settings = _settings(tmp_path)
    row = _secondary(db_session, settings)
    with pytest.raises(ManagedDomainError):
        _configure(db_session, settings, row, **kw)


# --- exports: manifest + per-domain credentials --------------------------------


def test_manifest_carries_overrides_but_never_the_token(db_session, tmp_path):
    settings = _settings(tmp_path)
    _global(db_session, settings)
    ensure_default_managed_domain(db_session, settings)
    row = _secondary(db_session, settings)
    _public_app(db_session, "shop", "shop.example.org")
    _public_app(db_session, "status", "status.example.net")
    _configure(
        db_session, settings, row,
        acme_enabled="on", acme_ca="letsencrypt_test", cf_token=OWN_TOKEN,
    )
    write_acme_domains_export(db_session, settings)
    manifest = _manifest(settings)
    shop = manifest["shop.example.org"]
    assert shop["acme_enabled"] is True
    assert shop["acme_ca"] == "letsencrypt_test"
    assert shop["cf_credentials"] == "example.org"
    assert shop["cf_account_id"] == ""
    assert shop["cf_zone_id"] == ZONE2
    # Default domain untouched → legacy manifest entry (inherit everything).
    status = manifest["status.example.net"]
    for key in ("acme_enabled", "acme_ca", "cf_credentials", "cf_account_id", "cf_zone_id"):
        assert key not in status
    raw = (Path(settings.exports_dir) / "acme-domains.json").read_text(encoding="utf-8")
    assert OWN_TOKEN not in raw and GLOBAL_TOKEN not in raw


def test_domain_credentials_file_lifecycle(db_session, tmp_path):
    settings = _settings(tmp_path)
    _global(db_session, settings)
    row = _secondary(db_session, settings)
    creds = Path(settings.exports_dir) / "acme-credentials" / "example.org.env"
    _configure(db_session, settings, row, cf_token=OWN_TOKEN)
    assert f"CF_Token='{OWN_TOKEN}'" in creds.read_text(encoding="utf-8")
    runtime = (Path(settings.exports_dir) / "acme-runtime.env").read_text(encoding="utf-8")
    assert OWN_TOKEN not in runtime
    # ACME switched off for the domain → its token is no longer exported.
    _configure(db_session, settings, row, acme_enabled="off")
    assert not creds.exists()
    _configure(db_session, settings, row, acme_enabled="on")
    assert creds.exists()
    _configure(db_session, settings, row, acme_enabled="on", clear_cf_token=True)
    assert not creds.exists()


def test_global_token_exported_when_only_a_domain_enables_acme(db_session, tmp_path):
    settings = _settings(tmp_path)
    _global(db_session, settings, enabled=False)
    runtime = Path(settings.exports_dir) / "acme-runtime.env"
    assert GLOBAL_TOKEN not in runtime.read_text(encoding="utf-8")
    row = _secondary(db_session, settings)
    assert any_acme_enabled(db_session, settings) is False
    _configure(db_session, settings, row, acme_enabled="on")
    assert any_acme_enabled(db_session, settings) is True
    write_acme_runtime_env(db_session, settings)
    text = runtime.read_text(encoding="utf-8")
    assert "ACME_ENABLED=0" in text
    assert GLOBAL_TOKEN in text


def test_trigger_reconcile_runs_when_a_domain_enables_acme(db_session, tmp_path):
    settings = _settings(tmp_path)
    ensure_acme_settings(db_session)
    ok, _ = trigger_reconcile(db_session, settings, actor="admin@example.com")
    assert ok is False
    row = _secondary(db_session, settings)
    _configure(db_session, settings, row, acme_enabled="on")
    ok, _ = trigger_reconcile(db_session, settings, actor="admin@example.com")
    assert ok is True
    assert (Path(settings.portal_data_dir) / "certs" / ".reconcile_request").is_file()


# --- HTTP-01 native renew honours the domain --------------------------------------


def test_http01_renew_uses_domain_ca_and_switch(db_session, tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    _global(db_session, settings, ca="letsencrypt")
    row = _secondary(db_session, settings, challenge="http-01", zone="")
    _public_app(db_session, "shop", "shop.example.org")
    _configure(db_session, settings, row, acme_ca="letsencrypt_test")
    write_acme_domains_export(db_session, settings)
    from app.acme.certificate_domain_service import sync_certificate_domains_from_manifest

    sync_certificate_domains_from_manifest(db_session, settings)
    set_provider_type(db_session, "shop.example.org", PROVIDER_HTTP)
    seen = {}

    def fake_issue(_settings, fqdn, *, acme_ca, contact_email):
        seen["call"] = (fqdn, acme_ca)

    monkeypatch.setattr(renew_service, "issue_or_renew_http01", fake_issue)
    monkeypatch.setattr(renew_service, "mark_valid_from_disk", lambda *a, **k: None)
    ok, _ = renew_service.renew_domain(
        db_session, settings, "shop.example.org", actor="admin@example.com"
    )
    assert ok is True
    assert seen["call"] == ("shop.example.org", "letsencrypt_test")
    assert effective_acme_for_fqdn(db_session, settings, "shop.example.org") == (
        True,
        "letsencrypt_test",
    )

    _configure(db_session, settings, row, acme_enabled="off")
    seen.clear()
    ok, msg = renew_service.renew_domain(
        db_session, settings, "shop.example.org", actor="admin@example.com"
    )
    assert ok is False and "désactivé" in msg
    assert not seen


# --- admin screens --------------------------------------------------------------


def _seed(db_session) -> tuple[ManagedDomain, ManagedDomain]:
    default = ManagedDomain(domain="example.net", is_default=True, challenge="auto")
    other = ManagedDomain(domain="example.org", challenge="dns-01", cf_zone_id=ZONE)
    db_session.add_all([default, other])
    db_session.commit()
    return default, other


def test_admin_acme_page_has_one_card_per_domain(client, db_session):
    default, other = _seed(db_session)
    resp = client.get("/admin/acme", headers=ADMIN)
    assert resp.status_code == 200
    for row in (default, other):
        assert f'id="domain-{row.id}"' in resp.text
        assert f'action="/admin/domains/{row.id}/acme"' in resp.text
    assert 'name="acme_enabled"' in resp.text
    assert 'name="cf_token"' in resp.text


def test_admin_domain_acme_post_saves_and_redirects(client, db_session):
    _, other = _seed(db_session)
    resp = client.post(
        f"/admin/domains/{other.id}/acme",
        data={
            "challenge": "dns-01",
            "acme_enabled": "on",
            "acme_ca": "letsencrypt_test",
            "cf_zone_id": ZONE,
            "cf_account_id": ACCOUNT,
            "cf_token": OWN_TOKEN,
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.headers["location"] == f"/admin/acme#domain-{other.id}"
    db_session.expire_all()
    row = db_session.query(ManagedDomain).filter_by(id=other.id).one()
    assert row.acme_enabled is True
    assert row.acme_ca == "letsencrypt_test"
    assert row.cf_account_id == ACCOUNT
    assert row.cf_token_encrypted


def test_admin_domain_acme_post_invalid_keeps_row(client, db_session):
    _, other = _seed(db_session)
    resp = client.post(
        f"/admin/domains/{other.id}/acme",
        data={"challenge": "dns-01", "acme_ca": "bogus", "cf_zone_id": ZONE},
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.expire_all()
    assert db_session.query(ManagedDomain).filter_by(id=other.id).one().acme_ca == ""


def test_domains_update_without_acme_fields_keeps_them(client, db_session):
    _, other = _seed(db_session)
    resp = client.post(
        f"/admin/domains/{other.id}/update",
        data={"enabled": "on"},
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.expire_all()
    row = db_session.query(ManagedDomain).filter_by(id=other.id).one()
    assert (row.challenge, row.cf_zone_id) == ("dns-01", ZONE)


# --- reconcile-certs.sh (static) -----------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "rel", ["docker/acme/reconcile-certs.sh", "deploy/docker/acme/reconcile-certs.sh"]
)
def test_reconcile_script_applies_domain_config(rel):
    text = (REPO_ROOT / rel).read_text(encoding="utf-8")
    for needle in (
        'opt("cf_credentials")',
        'opt("acme_ca")',
        'has("acme_enabled")',
        "use_domain_config",
        'CRED_DIR="${ACME_CREDENTIALS_DIR:-$EXPORTS/acme-credentials}"',
        "cert_ca_mismatch",
        'for srv in $SERVERS; do',
    ):
        assert needle in text, needle
