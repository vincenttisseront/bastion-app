"""Portal « Mes liens » — pin managed-domain public_proxy apps on the profile."""

from __future__ import annotations

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.access_modes import app_launch_url, normalize_access_mode
from app.audit import log_action
from app.bastion.m2m_policy import validate_bypass_path
from app.bastion.nginx_public_proxy_export import iter_public_proxy_apps
from app.bastion.pending_host_service import (
    enabled_domain_names,
    hostname_is_managed,
    managed_domain_suffixes,
)
from app.models import App, UserPublicAppLink, utcnow
from app.portal_settings_service import ensure_portal_settings
from app.setup_wizard_service import get_effective_portal_domain
from app.sso_settings import Settings
from app.web.app_logos import logo_public_url
from app.web.user_link_logos import clear_link_logo, link_logo_public_url


class PublicLinkError(RuntimeError):
    """Personal public-proxy link add/remove refused."""


def _managed_suffixes(db: Session, settings: Settings) -> list[str]:
    portal_row = ensure_portal_settings(db, settings)
    portal_domain = get_effective_portal_domain(db, settings)
    return managed_domain_suffixes(
        portal_domain=portal_domain,
        extra_raw=getattr(portal_row, "managed_domain_suffixes", None),
        domains=enabled_domain_names(db),
    )


def is_linkable_public_proxy(
    app: App,
    *,
    suffixes: list[str],
) -> bool:
    """True for enabled public_proxy apps whose FQDN is under managed domains."""
    if not getattr(app, "enabled", True):
        return False
    if normalize_access_mode(app.access_mode) != "public_proxy":
        return False
    fqdn = (app.public_fqdn or "").strip()
    if not fqdn:
        return False
    return hostname_is_managed(fqdn, suffixes)


def list_eligible_public_proxy_apps(db: Session, settings: Settings) -> list[App]:
    """Enabled public_proxy apps on managed domain suffixes (alphabetical)."""
    suffixes = _managed_suffixes(db, settings)
    if not suffixes:
        return []
    return [
        app
        for app in iter_public_proxy_apps(db)
        if is_linkable_public_proxy(app, suffixes=suffixes)
    ]


def list_linked_app_ids(db: Session, keycloak_user_id: str | None) -> list[int]:
    """Return distinct pinned public-proxy application ids, oldest pin first."""
    return list(
        dict.fromkeys(
            int(link.application_id) for link in list_linked_links(db, keycloak_user_id)
        )
    )


def list_linked_links(
    db: Session, keycloak_user_id: str | None
) -> list[UserPublicAppLink]:
    """Return the user's pins (several per app possible, one per path), oldest first."""
    kid = (keycloak_user_id or "").strip()
    if not kid:
        return []
    return (
        db.query(UserPublicAppLink)
        .filter(UserPublicAppLink.keycloak_user_id == kid)
        .order_by(UserPublicAppLink.created_at.asc(), UserPublicAppLink.id.asc())
        .all()
    )


def get_owned_link(
    db: Session, *, keycloak_user_id: str | None, link_id: int
) -> UserPublicAppLink | None:
    """Return the pin only if it belongs to ``keycloak_user_id``."""
    kid = (keycloak_user_id or "").strip()
    if not kid:
        return None
    return (
        db.query(UserPublicAppLink)
        .filter_by(id=link_id, keycloak_user_id=kid)
        .first()
    )


def linked_app_url(app: App, path: str | None) -> str:
    """Launch URL for a pin: site root, or ``path`` appended on the public FQDN."""
    p = (path or "").strip()
    if not p:
        return app_launch_url(app)
    fqdn = (app.public_fqdn or "").strip()
    return f"https://{fqdn}{p}"


def serialize_public_link_tile(
    app: App,
    *,
    is_linked: bool,
    path: str | None = None,
    link_id: int | None = None,
    link: UserPublicAppLink | None = None,
) -> dict:
    fqdn = (app.public_fqdn or "").strip()
    custom_logo = link_logo_public_url(link) if link is not None and link.logo_path else None
    return {
        "id": app.id,
        "link_id": link_id,
        "slug": app.slug,
        "label": app.label,
        "description": app.description or "",
        "public_fqdn": fqdn,
        "path": (path or "").strip(),
        "launch_url": linked_app_url(app, path),
        "logo_url": custom_logo or logo_public_url(app),
        "has_custom_logo": custom_logo is not None,
        "is_linked": is_linked,
    }


def profile_public_link_tiles(
    db: Session,
    settings: Settings,
    *,
    keycloak_user_id: str | None,
) -> tuple[list[dict], list[dict]]:
    """Return ``(linked_tiles, available_tiles)`` for Mon profil → Mes liens."""
    eligible = list_eligible_public_proxy_apps(db, settings)
    by_id = {app.id: app for app in eligible}

    linked: list[dict] = []
    for link in list_linked_links(db, keycloak_user_id):
        app = by_id.get(link.application_id)
        if app is None:
            continue
        linked.append(
            serialize_public_link_tile(
                app, is_linked=True, path=link.path, link_id=link.id, link=link
            )
        )

    # Already-pinned apps stay listed: they can be pinned again on another path.
    available: list[dict] = [
        serialize_public_link_tile(app, is_linked=False) for app in eligible
    ]
    return linked, available


def _require_eligible_app(
    db: Session,
    settings: Settings,
    application_id: int,
) -> App:
    app = db.query(App).filter_by(id=application_id).first()
    if app is None or not is_linkable_public_proxy(app, suffixes=_managed_suffixes(db, settings)):
        raise PublicLinkError(
            "Seuls les proxy publics sur un domaine géré peuvent être ajoutés"
        )
    return app


def _normalize_link_path(path: str | None) -> str:
    """Return a validated sub-path (e.g. ``/admin/``) or ``""`` for the site root."""
    raw = (path or "").strip()
    if not raw:
        # "" not None: NULLs never collide in the (user, app, path) unique index.
        return ""
    normalized = validate_bypass_path(raw)
    if normalized is None:
        raise PublicLinkError(
            "Chemin invalide (préfixe avec « / » final, ou chemin exact — pas « / » seul)"
        )
    return normalized


def add_public_link(
    db: Session,
    settings: Settings,
    *,
    keycloak_user_id: str | None,
    application_id: int,
    actor: str,
    path: str | None = None,
    ip_address: str | None = None,
) -> bool:
    """Pin a managed public_proxy app, optionally on a sub-path. Returns True if created."""
    kid = (keycloak_user_id or "").strip()
    if not kid:
        raise PublicLinkError("Identité utilisateur requise pour Mes liens")
    app = _require_eligible_app(db, settings, application_id)
    normalized_path = _normalize_link_path(path)

    existing = (
        db.query(UserPublicAppLink)
        .filter(
            UserPublicAppLink.keycloak_user_id == kid,
            UserPublicAppLink.application_id == application_id,
        )
        .filter(
            or_(UserPublicAppLink.path.is_(None), UserPublicAppLink.path == "")
            if not normalized_path
            else UserPublicAppLink.path == normalized_path
        )
        .first()
    )
    if existing is not None:
        return False

    db.add(
        UserPublicAppLink(
            keycloak_user_id=kid,
            application_id=application_id,
            path=normalized_path,
            created_at=utcnow(),
        )
    )
    db.commit()
    log_action(
        db,
        actor=actor,
        action="portal.public_link_add",
        target=app.slug,
        details={"application_id": application_id, "path": normalized_path},
        ip_address=ip_address,
    )
    return True


def remove_public_link(
    db: Session,
    *,
    keycloak_user_id: str | None,
    link_id: int,
    actor: str,
    ip_address: str | None = None,
) -> bool:
    """Unpin one of the caller's links. Returns True if a row was deleted.

    Another user's link is treated as absent. Stale pins (app disabled / left
    managed set) can still be removed.
    """
    kid = (keycloak_user_id or "").strip()
    if not kid:
        raise PublicLinkError("Identité utilisateur requise pour Mes liens")
    row = get_owned_link(db, keycloak_user_id=kid, link_id=link_id)
    if row is None:
        return False
    application_id = row.application_id
    path = row.path or ""
    app = db.query(App).filter_by(id=application_id).first()
    clear_link_logo(row)
    db.delete(row)
    db.commit()
    log_action(
        db,
        actor=actor,
        action="portal.public_link_remove",
        target=(app.slug if app else str(application_id)),
        details={"application_id": application_id, "link_id": link_id, "path": path},
        ip_address=ip_address,
    )
    return True
