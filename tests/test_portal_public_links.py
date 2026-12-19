"""Portal Mes liens — pin managed-domain public_proxy apps on profile."""

from __future__ import annotations

import pytest

from app.models import App, PortalSettings, UserPublicAppLink
from app.sso_settings import Settings
from app.web.portal_public_links import (
    PublicLinkError,
    add_public_link,
    is_linkable_public_proxy,
    list_eligible_public_proxy_apps,
    list_linked_app_ids,
    profile_public_link_tiles,
    remove_public_link,
)


def _settings(**kwargs) -> Settings:
    base = {
        "portal_domain": "portal.example.org",
        "sso_portal_default_realm_slug": "default",
        "vault_portal_internal_token": "test-secret",
    }
    base.update(kwargs)
    return Settings(**base)  # type: ignore[call-arg]


def _seed_portal_domain(db_session, domain: str = "portal.example.org") -> None:
    row = db_session.query(PortalSettings).filter_by(id=1).first()
    if row is None:
        row = PortalSettings(id=1, portal_domain=domain)
        db_session.add(row)
    else:
        row.portal_domain = domain
    db_session.commit()


def _make_public_proxy(
    db_session,
    *,
    slug: str,
    fqdn: str,
    enabled: bool = True,
) -> App:
    app = App(
        slug=slug,
        label=slug.title(),
        upstream_url=f"http://10.0.0.10/{slug}/",
        access_mode="public_proxy",
        public_fqdn=fqdn,
        enabled=enabled,
    )
    db_session.add(app)
    db_session.commit()
    return app


def test_is_linkable_requires_managed_public_proxy():
    from app.bastion.pending_host_service import managed_domain_suffixes

    suffixes = managed_domain_suffixes(portal_domain="portal.example.org")
    ok = App(
        slug="zabbix",
        label="Zabbix",
        upstream_url="http://10.0.0.10/",
        access_mode="public_proxy",
        public_fqdn="zabbix.example.org",
        enabled=True,
    )
    noise = App(
        slug="noise",
        label="Noise",
        upstream_url="http://10.0.0.11/",
        access_mode="public_proxy",
        public_fqdn="www.other.example.net",
        enabled=True,
    )
    sso = App(
        slug="wiki",
        label="Wiki",
        upstream_url="https://wiki.example.org/",
        access_mode="sso_gate",
        enabled=True,
    )
    assert is_linkable_public_proxy(ok, suffixes=suffixes)
    assert not is_linkable_public_proxy(noise, suffixes=suffixes)
    assert not is_linkable_public_proxy(sso, suffixes=suffixes)


def test_list_eligible_filters_unmanaged_and_disabled(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    zabbix = _make_public_proxy(
        db_session, slug="zabbix", fqdn="zabbix.example.org"
    )
    _make_public_proxy(db_session, slug="noise", fqdn="www.other.example.net")
    _make_public_proxy(
        db_session, slug="off", fqdn="off.example.org", enabled=False
    )

    eligible = list_eligible_public_proxy_apps(db_session, settings)
    assert [a.slug for a in eligible] == ["zabbix"]
    assert eligible[0].id == zabbix.id


def test_add_remove_public_link(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    app = _make_public_proxy(db_session, slug="zabbix", fqdn="zabbix.example.org")

    assert list_linked_app_ids(db_session, "kc-alice") == []
    assert add_public_link(
        db_session,
        settings,
        keycloak_user_id="kc-alice",
        application_id=app.id,
        actor="alice@example.com",
    )
    assert list_linked_app_ids(db_session, "kc-alice") == [app.id]
    link = db_session.query(UserPublicAppLink).one()
    assert link.path == ""
    assert (
        add_public_link(
            db_session,
            settings,
            keycloak_user_id="kc-alice",
            application_id=app.id,
            actor="alice@example.com",
        )
        is False
    )
    assert remove_public_link(
        db_session,
        keycloak_user_id="kc-alice",
        link_id=link.id,
        actor="alice@example.com",
    )
    assert list_linked_app_ids(db_session, "kc-alice") == []
    assert db_session.query(UserPublicAppLink).count() == 0


def test_add_rejects_unmanaged_fqdn(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    noise = _make_public_proxy(
        db_session, slug="noise", fqdn="www.other.example.net"
    )
    with pytest.raises(PublicLinkError):
        add_public_link(
            db_session,
            settings,
            keycloak_user_id="kc-alice",
            application_id=noise.id,
            actor="alice@example.com",
        )


def test_profile_tiles_split_linked_and_available(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    zabbix = _make_public_proxy(
        db_session, slug="zabbix", fqdn="zabbix.example.org"
    )
    grafana = _make_public_proxy(
        db_session, slug="grafana", fqdn="grafana.example.org"
    )
    add_public_link(
        db_session,
        settings,
        keycloak_user_id="kc-alice",
        application_id=zabbix.id,
        actor="alice@example.com",
    )

    linked, available = profile_public_link_tiles(
        db_session, settings, keycloak_user_id="kc-alice"
    )
    assert [t["slug"] for t in linked] == ["zabbix"]
    assert linked[0]["launch_url"].startswith("https://zabbix.example.org")
    assert linked[0]["link_id"] is not None
    # Pinned apps stay available so they can be pinned again on another path.
    assert sorted(t["slug"] for t in available) == ["grafana", "zabbix"]
    assert {t["id"] for t in available} == {grafana.id, zabbix.id}
    assert all(t["link_id"] is None for t in available)


def test_add_public_link_with_path(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    app = _make_public_proxy(db_session, slug="zabbix", fqdn="zabbix.example.org")

    assert add_public_link(
        db_session,
        settings,
        keycloak_user_id="kc-alice",
        application_id=app.id,
        actor="alice@example.com",
        path="/admin/",
    )
    linked, _available = profile_public_link_tiles(
        db_session, settings, keycloak_user_id="kc-alice"
    )
    assert linked[0]["path"] == "/admin/"
    assert linked[0]["launch_url"] == "https://zabbix.example.org/admin/"


def test_add_public_link_rejects_invalid_path(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    app = _make_public_proxy(db_session, slug="zabbix", fqdn="zabbix.example.org")

    with pytest.raises(PublicLinkError):
        add_public_link(
            db_session,
            settings,
            keycloak_user_id="kc-alice",
            application_id=app.id,
            actor="alice@example.com",
            path="/",
        )


def test_audit_catalog_has_public_link_events():
    from app.audit.event_catalog import resolve_event

    added = resolve_event(action="portal.public_link_add")
    removed = resolve_event(action="portal.public_link_remove")
    assert added.code == "BST-ADM-0009"
    assert removed.code == "BST-ADM-0010"


def _add(db_session, settings, app, *, user="kc-alice", path=None) -> bool:
    return add_public_link(
        db_session,
        settings,
        keycloak_user_id=user,
        application_id=app.id,
        actor=f"{user}@example.com",
        path=path,
    )


def test_multiple_pins_same_app_distinct_paths(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    app = _make_public_proxy(db_session, slug="www", fqdn="www.example.org")

    assert _add(db_session, settings, app)
    assert _add(db_session, settings, app, path="/admin/")

    linked, available = profile_public_link_tiles(
        db_session, settings, keycloak_user_id="kc-alice"
    )
    assert [t["path"] for t in linked] == ["", "/admin/"]
    assert linked[0]["launch_url"].startswith("https://www.example.org")
    assert linked[1]["launch_url"] == "https://www.example.org/admin/"
    assert len({t["link_id"] for t in linked}) == 2
    assert [t["slug"] for t in available] == ["www"]
    assert list_linked_app_ids(db_session, "kc-alice") == [app.id]


def test_duplicate_exact_pin_returns_false(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    app = _make_public_proxy(db_session, slug="www", fqdn="www.example.org")

    assert _add(db_session, settings, app, path="/admin/")
    assert _add(db_session, settings, app, path="/admin/") is False
    assert _add(db_session, settings, app)
    assert _add(db_session, settings, app, path="  ") is False
    assert db_session.query(UserPublicAppLink).count() == 2


def test_duplicate_root_pin_detected_on_legacy_null_path(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    app = _make_public_proxy(db_session, slug="www", fqdn="www.example.org")
    db_session.add(
        UserPublicAppLink(keycloak_user_id="kc-alice", application_id=app.id, path=None)
    )
    db_session.commit()

    assert _add(db_session, settings, app) is False


def test_remove_one_pin_keeps_the_other(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    app = _make_public_proxy(db_session, slug="www", fqdn="www.example.org")
    _add(db_session, settings, app)
    _add(db_session, settings, app, path="/admin/")
    root, admin = (
        db_session.query(UserPublicAppLink).order_by(UserPublicAppLink.id).all()
    )

    assert remove_public_link(
        db_session,
        keycloak_user_id="kc-alice",
        link_id=root.id,
        actor="alice@example.com",
    )
    linked, _available = profile_public_link_tiles(
        db_session, settings, keycloak_user_id="kc-alice"
    )
    assert [t["link_id"] for t in linked] == [admin.id]
    assert linked[0]["path"] == "/admin/"


def test_cannot_remove_another_users_link(db_session):
    _seed_portal_domain(db_session)
    settings = _settings()
    app = _make_public_proxy(db_session, slug="www", fqdn="www.example.org")
    _add(db_session, settings, app, user="kc-alice")
    link = db_session.query(UserPublicAppLink).one()

    assert (
        remove_public_link(
            db_session,
            keycloak_user_id="kc-bob",
            link_id=link.id,
            actor="bob@example.com",
        )
        is False
    )
    assert db_session.query(UserPublicAppLink).count() == 1


def test_audit_catalog_has_public_link_logo_events():
    from app.audit.event_catalog import resolve_event

    assert resolve_event(action="portal.public_link_logo_updated").code == "BST-ADM-0011"
    assert resolve_event(action="portal.public_link_logo_removed").code == "BST-ADM-0012"
