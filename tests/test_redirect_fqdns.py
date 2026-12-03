"""App.redirect_fqdns — extra domains answering 301 → public_fqdn."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.bastion.acme_domains_export import build_acme_domains_manifest
from app.bastion.nginx_known_hosts_export import collect_known_hostnames
from app.bastion.nginx_public_proxy_export import (
    generate_public_proxy_apps_inventory,
    generate_public_proxy_server_block,
)
from app.bastion.nginx_subdomain_export import generate_subdomain_server_block
from app.bastion.redirect_fqdns import (
    active_redirect_fqdns,
    generate_redirect_server_block,
    parse_redirect_fqdns,
    validate_redirect_fqdns,
)
from app.models import App
from app.sso_settings import Settings

ADMIN_HEADERS = {
    "X-Email": "admin@example.com",
    "X-Preferred-Username": "admin",
    "X-Groups": "portal-admins",
}


def _settings(tmp_path) -> Settings:
    return Settings(  # type: ignore[call-arg]
        portal_domain="portal.example.com",
        sso_portal_default_realm_slug="example-corp",
        exports_dir=str(tmp_path),
    )


def _app(db: Session, **kw) -> App:
    base = {
        "slug": "ipnoria",
        "label": "IPnoria",
        "upstream_url": "https://172.24.0.200",
        "access_mode": "public_proxy",
        "public_fqdn": "www.ipnoria.tech",
        "enabled": True,
    }
    base.update(kw)
    app = App(**base)
    db.add(app)
    db.commit()
    db.refresh(app)
    return app


def test_parse_normalizes_and_dedupes():
    hosts, errors = parse_redirect_fqdns(
        "IPnoria.tech\nhttps://old.ipnoria.tech/path, ipnoria.tech ;  \n"
    )
    assert errors == []
    assert hosts == ["ipnoria.tech", "old.ipnoria.tech"]


def test_parse_rejects_invalid():
    hosts, errors = parse_redirect_fqdns("localhost\n*.ipnoria.tech\nbad_host!.fr\nok.fr:8443")
    assert hosts == []
    assert len(errors) == 4


def test_validate_collisions(db_session, tmp_path):
    _app(db_session, slug="other", public_fqdn="other.example.com",
         redirect_fqdns=json.dumps(["legacy.example.com"]))
    me = _app(db_session)
    errs = validate_redirect_fqdns(
        db_session,
        hosts=["www.ipnoria.tech", "portal.example.com", "other.example.com",
               "legacy.example.com", "ipnoria.tech"],
        canonical_fqdn="www.ipnoria.tech",
        portal_domain="portal.example.com",
        app_id=me.id,
    )
    assert len(errs) == 4
    assert not any("« ipnoria.tech »" in e for e in errs)


def test_active_only_for_proxy_modes():
    from types import SimpleNamespace

    app = SimpleNamespace(
        access_mode="sso_gate", public_fqdn="www.ipnoria.tech",
        redirect_fqdns=json.dumps(["ipnoria.tech"]),
    )
    assert active_redirect_fqdns(app) == []
    app.access_mode = "subdomain_proxy"
    assert active_redirect_fqdns(app) == ["ipnoria.tech"]


def test_redirect_block_appended_to_public_proxy(db_session):
    app = _app(db_session, redirect_fqdns=json.dumps(["ipnoria.tech", "ipnoria.fr"]))
    block = generate_redirect_server_block(app)
    assert "server_name ipnoria.tech ipnoria.fr;" in block
    assert 'return 301 "https://www.ipnoria.tech$request_uri";' in block
    assert "proxy_pass" not in block
    full = generate_public_proxy_server_block(app)
    assert full.count("server {") == 2
    assert full.endswith(block)
    inv = generate_public_proxy_apps_inventory(db_session)
    assert inv["applications"][0]["redirect_fqdns"] == ["ipnoria.tech", "ipnoria.fr"]


def test_no_redirect_block_when_empty(db_session):
    app = _app(db_session)
    assert generate_redirect_server_block(app) == ""
    assert generate_public_proxy_server_block(app).count("server {") == 1


def test_redirect_block_appended_to_subdomain(db_session, tmp_path):
    app = _app(
        db_session, access_mode="subdomain_proxy",
        redirect_fqdns=json.dumps(["ipnoria.tech"]),
    )
    conf = generate_subdomain_server_block(app, _settings(tmp_path))
    assert "server_name ipnoria.tech;" in conf
    assert 'return 301 "https://www.ipnoria.tech$request_uri";' in conf


def test_acme_and_known_hosts_include_aliases(db_session, tmp_path):
    _app(db_session, redirect_fqdns=json.dumps(["ipnoria.tech"]))
    settings = _settings(tmp_path)
    manifest = build_acme_domains_manifest(db_session, settings)
    rows = {d["fqdn"]: d for d in manifest["domains"]}
    assert rows["ipnoria.tech"]["slug"] == "ipnoria"
    assert rows["ipnoria.tech"]["family"] == "public_proxy"
    assert "www.ipnoria.tech" in rows
    assert "ipnoria.tech" in collect_known_hostnames(db_session, settings)


def _edit_form(**kw) -> dict:
    data = {
        "label": "IPnoria",
        "upstream_url": "https://172.24.0.200",
        "access_mode": "public_proxy",
        "public_fqdn": "www.ipnoria.tech",
        "description": "",
        "enabled": "on",
    }
    data.update(kw)
    return data


def test_edit_saves_redirect_fqdns(client: TestClient, db_session: Session, monkeypatch):
    app = _app(db_session)
    monkeypatch.setattr("app.web.pages.export_app_catalogue_files", lambda db, settings: {})
    monkeypatch.setattr(
        "app.web.pages.request_host_apply",
        lambda settings, exported_files=0: {"ok": True, "path": "x"},
    )
    page = client.get(f"/admin/apps/{app.slug}/edit", headers=ADMIN_HEADERS)
    assert 'name="redirect_fqdns"' in page.text

    resp = client.post(
        f"/admin/apps/{app.slug}/edit",
        headers=ADMIN_HEADERS,
        data=_edit_form(redirect_fqdns="ipnoria.tech\n"),
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.refresh(app)
    assert json.loads(app.redirect_fqdns) == ["ipnoria.tech"]

    page = client.get(f"/admin/apps/{app.slug}/edit", headers=ADMIN_HEADERS)
    assert ">ipnoria.tech</textarea>" in page.text

    resp = client.post(
        f"/admin/apps/{app.slug}/edit",
        headers=ADMIN_HEADERS,
        data=_edit_form(redirect_fqdns=""),
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.refresh(app)
    assert app.redirect_fqdns is None


def test_edit_rejects_alias_used_by_other_app(
    client: TestClient, db_session: Session, monkeypatch
):
    _app(db_session, slug="other", public_fqdn="ipnoria.tech")
    app = _app(db_session)
    monkeypatch.setattr("app.web.pages.export_app_catalogue_files", lambda db, settings: {})
    resp = client.post(
        f"/admin/apps/{app.slug}/edit",
        headers=ADMIN_HEADERS,
        data=_edit_form(redirect_fqdns="ipnoria.tech"),
        follow_redirects=False,
    )
    assert resp.status_code == 200
    assert "déjà utilisé par l&#39;application other" in resp.text or (
        "déjà utilisé par l'application other" in resp.text
    )
    assert ">ipnoria.tech</textarea>" in resp.text
    db_session.refresh(app)
    assert app.redirect_fqdns is None
