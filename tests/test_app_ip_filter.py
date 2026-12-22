"""Per-app source-IP allowlist: entries, nginx vhosts, groups and app forms."""

from __future__ import annotations

import re

import pytest

from app.bastion.nginx_public_proxy_export import generate_public_proxy_apps_nginx
from app.bastion.nginx_subdomain_export import generate_subdomain_server_block
from app.ip_access import (
    IpGroupError,
    allowed_networks,
    create_ip_group,
    delete_ip_group,
    entry_networks,
    parse_entries,
)
from app.models import App, IpGroup
from app.sso_settings import Settings, get_settings

ADMIN = {"X-Email": "admin@example.com", "X-Groups": "portal-admins"}
ACTOR = "admin@example.com"


def _app(db, slug: str = "shop", mode: str = "public_proxy", **kw) -> App:
    app = App(
        slug=slug,
        label=slug.title(),
        upstream_url="http://10.0.0.10:8080/",
        access_mode=mode,
        public_fqdn=f"{slug}.example.com",
        enabled=True,
        **kw,
    )
    db.add(app)
    db.commit()
    return app


def _group(db, name: str = "Agences", entries: str = "203.0.113.0/24") -> IpGroup:
    return create_ip_group(db, name=name, description="", entries=entries, actor=ACTOR)


def test_parse_entries_canonicalizes_and_keeps_comments():
    lines, errors = parse_entries(
        "# titre\n203.0.113.7/32  # poste\n198.51.100.9/24, 2001:db8::1\n203.0.113.7\n"
    )
    assert errors == []
    assert lines == ["203.0.113.7  # poste", "198.51.100.0/24", "2001:db8::1"]


@pytest.mark.parametrize(
    "bad", ["nope", "0.0.0.0/0", "10.0.0.0/4", "fe80::1%eth0", "1.2.3.4}"]
)
def test_parse_entries_rejects(bad):
    lines, errors = parse_entries(bad)
    assert lines == [] and errors


def test_comment_never_reaches_nginx():
    assert entry_networks("10.1.0.0/16 # x; } allow all;") == ["10.1.0.0/16"]


def test_unrestricted_app_has_no_filter(db_session):
    _app(db_session)
    conf = generate_public_proxy_apps_nginx(db_session)
    assert "geo $" not in conf and "return 403" not in conf


@pytest.mark.parametrize("mode", ["public_proxy", "subdomain_proxy"])
def test_vhost_filters_union_of_groups_and_local_entries(db_session, mode):
    app = _app(db_session, mode=mode, ip_allowlist="198.51.100.4  # bureau")
    app.ip_groups = [_group(db_session)]
    db_session.commit()
    assert allowed_networks(app) == ["198.51.100.4", "203.0.113.0/24"]

    if mode == "public_proxy":
        conf = generate_public_proxy_apps_nginx(db_session)
    else:
        conf = generate_subdomain_server_block(app, get_settings())
    geo = conf[conf.index("geo $bastion_ipf_") : conf.index("server {")]
    assert "default 0;" in geo
    assert "198.51.100.4 1;" in geo and "203.0.113.0/24 1;" in geo
    # Server level, before any location: every path of the vhost is covered.
    server = conf[conf.index("server {") :]
    assert server.index("return 403;") < server.index("\n    location ")
    # allow/deny here would drop the http{}-level WAF bans.
    assert not re.search(r"^\s*(allow|deny)\s", conf, re.MULTILINE)


def test_assigned_group_without_network_fails_closed(db_session):
    app = _app(db_session)
    app.ip_groups = [IpGroup(name="vide", entries="")]
    db_session.commit()
    conf = generate_public_proxy_apps_nginx(db_session)
    assert "default 0;\n}" in conf and "return 403;" in conf


def test_group_validation_and_delete_guard(db_session):
    group = _group(db_session)
    with pytest.raises(IpGroupError):
        _group(db_session)  # duplicate name
    with pytest.raises(IpGroupError):
        _group(db_session, name="Vide", entries="# rien")
    app = _app(db_session)
    app.ip_groups = [group]
    db_session.commit()
    with pytest.raises(IpGroupError):
        delete_ip_group(db_session, group.id, actor=ACTOR)
    db_session.delete(app)
    db_session.commit()
    assert delete_ip_group(db_session, group.id, actor=ACTOR) == "Agences"


def test_purge_application_releases_group(db_session):
    from app.admin.app_delete import purge_application

    group = _group(db_session)
    app = _app(db_session)
    app.ip_groups = [group]
    db_session.commit()
    purge_application(db_session, app)
    db_session.commit()
    assert group.apps == []


def _form(**kw) -> dict:
    return {
        "label": "Shop",
        "upstream_url": "http://10.0.0.10:8080/",
        "access_mode": "public_proxy",
        "public_fqdn": "shop.example.com",
        "enabled": "on",
        **kw,
    }


@pytest.fixture
def exports(tmp_path, client):
    """Keep generated confs and host-apply signals out of the repo."""
    settings = Settings(
        portal_domain="localhost",
        exports_dir=str(tmp_path / "exports"),
        portal_data_dir=str(tmp_path / "data"),
        infra_host_apply_root=str(tmp_path),
        vault_portal_internal_token="test-secret",
    )  # type: ignore[call-arg]
    client.app.dependency_overrides[get_settings] = lambda: settings
    return tmp_path / "exports"


def test_admin_group_lifecycle_and_app_assignment(client, db_session, exports):
    assert client.get("/admin/ip-groups", headers=ADMIN).status_code == 200
    client.post(
        "/admin/ip-groups",
        headers=ADMIN,
        data={"name": "Agences", "entries": "203.0.113.0/24"},
        follow_redirects=False,
    )
    group = db_session.query(IpGroup).one()

    client.post(
        "/admin/apps/create",
        headers=ADMIN,
        data=_form(slug="shop", ip_group_ids=[str(group.id)], ip_allowlist="198.51.100.4"),
        follow_redirects=False,
    )
    app = db_session.query(App).filter_by(slug="shop").one()
    assert app.ip_allowlist == "198.51.100.4"
    assert [g.name for g in app.ip_groups] == ["Agences"]
    conf = exports / "nginx-public-proxy-apps.conf"
    assert "203.0.113.0/24 1;" in conf.read_text(encoding="utf-8")

    page = client.get("/admin/apps/shop/edit", headers=ADMIN)
    assert f'name="ip_group_ids" value="{group.id}" checked' in page.text

    # Editing the group republishes the vhosts.
    client.post(
        f"/admin/ip-groups/{group.id}/update",
        headers=ADMIN,
        data={"name": "Agences", "entries": "192.0.2.0/24"},
        follow_redirects=False,
    )
    assert "192.0.2.0/24 1;" in conf.read_text(encoding="utf-8")

    listing = client.get("/admin/ip-groups", headers=ADMIN)
    assert "/admin/apps/shop/edit" in listing.text

    # Unassigning lifts the filter.
    client.post("/admin/apps/shop/edit", headers=ADMIN, data=_form(), follow_redirects=False)
    db_session.expire_all()
    assert app.ip_groups == [] and app.ip_allowlist is None
    assert "return 403" not in conf.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "extra", [{"ip_allowlist": "pas-une-ip"}, {"ip_group_ids": ["999"]}]
)
def test_edit_rejects_bad_filter_without_saving(client, db_session, exports, extra):
    app = _app(db_session, ip_allowlist="198.51.100.4")
    resp = client.post("/admin/apps/shop/edit", headers=ADMIN, data=_form(**extra))
    assert resp.status_code == 200
    db_session.expire_all()
    assert app.ip_allowlist == "198.51.100.4"


def test_mode_without_vhost_clears_filter(client, db_session, exports):
    app = _app(db_session, ip_allowlist="198.51.100.4")
    client.post(
        "/admin/apps/shop/edit",
        headers=ADMIN,
        data=_form(access_mode="sso_gate", ip_allowlist="198.51.100.4"),
        follow_redirects=False,
    )
    db_session.expire_all()
    assert app.ip_allowlist is None


def test_ip_groups_page_requires_admin(client):
    resp = client.get(
        "/admin/ip-groups",
        headers={"X-Email": "user@example.com", "X-Groups": "staff"},
        follow_redirects=False,
    )
    assert resp.status_code != 200
