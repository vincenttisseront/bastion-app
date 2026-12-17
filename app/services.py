"""Application catalogue CRUD (mutations via internal token)."""

from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.access_modes import (
    activesync_flags_for,
    is_user_catalogue_mode,
    normalize_access_mode,
    validate_app_access_fields,
)
from app.audit import log_action
from app.bastion.bastion_fields import normalize_auth_mode, normalize_sso_bridge
from app.bastion.m2m_policy import m2m_flags_for, normalize_bypass_paths
from app.bastion.public_proxy_sso_gate import normalize_gated_paths, sso_gate_flags_for
from app.database import get_db
from app.models import App
from app.rbac.effective_access_service import get_effective_apps_for_user
from app.robotic.identity_password_cache import forget_if_disabled
from app.security import require_internal_token
from app.sso_settings import Settings, get_settings
from app.web.user_context import UserContext, is_portal_admin, require_user_enriched

# Authenticated catalogue reads (portal alignment). Mutations use ``router`` below.
authenticated_router = APIRouter(
    prefix="/api/apps",
    tags=["apps"],
    dependencies=[Depends(require_user_enriched)],
)
# Machine-to-machine catalogue mutations.
router = APIRouter(
    prefix="/api/apps",
    tags=["apps"],
    dependencies=[Depends(require_internal_token)],
)

_APP_NOT_FOUND = {404: {"description": "Application introuvable"}}
_APP_CREATE_RESPONSES = {
    409: {"description": "Un slug d'application identique existe déjà"},
    422: {
        "description": "Validation access_mode / public_fqdn / m2m_bypass_paths",
    },
}
_APP_UPDATE_RESPONSES = {
    **_APP_NOT_FOUND,
    422: {
        "description": "Validation access_mode / public_fqdn / m2m_bypass_paths",
    },
}


class AppCreate(BaseModel):
    slug: str
    label: str
    upstream_url: str
    realm_slug: str | None = None
    access_mode: Literal[
        "sso_gate", "subdomain_proxy", "legacy_path_proxy", "public_proxy"
    ] = "sso_gate"
    public_fqdn: str | None = None
    auth_mode: str = "sso"
    sso_bridge: str = "trusted_headers"
    robotic_driver: str | None = None
    login_form_url: str | None = None
    login_username_field: str = "username"
    login_password_field: str = "password"
    login_extra_fields: str | None = None
    login_http_method: str = "POST"
    credential_mode: Literal["shared", "individual_required", "identite_utilisateur"] = "shared"
    identity_format: Literal["email", "username"] = "email"
    identity_password_session_cache: bool = False
    healthcheck_url: str | None = None
    enabled: bool = True
    allow_activesync: bool = False
    m2m_accept_basic: bool = False
    m2m_accept_bearer: bool = False
    m2m_bypass_paths: str | None = None
    m2m_bypass_long_timeout: bool = False
    sso_gated_paths: str | None = None
    upstream_tls_verify: bool = False
    tile_icon: str | None = None
    description: str | None = None
    logo_path: str | None = None


class AppUpdate(BaseModel):
    label: str | None = None
    upstream_url: str | None = None
    realm_slug: str | None = None
    access_mode: (
        Literal["sso_gate", "subdomain_proxy", "legacy_path_proxy", "public_proxy"] | None
    ) = None
    public_fqdn: str | None = None
    auth_mode: str | None = None
    sso_bridge: str | None = None
    robotic_driver: str | None = None
    login_form_url: str | None = None
    login_username_field: str | None = None
    login_password_field: str | None = None
    login_extra_fields: str | None = None
    login_http_method: str | None = None
    credential_mode: Literal["shared", "individual_required", "identite_utilisateur"] | None = None
    identity_format: Literal["email", "username"] | None = None
    identity_password_session_cache: bool | None = None
    healthcheck_url: str | None = None
    enabled: bool | None = None
    allow_activesync: bool | None = None
    m2m_accept_basic: bool | None = None
    m2m_accept_bearer: bool | None = None
    m2m_bypass_paths: str | None = None
    m2m_bypass_long_timeout: bool | None = None
    sso_gated_paths: str | None = None
    upstream_tls_verify: bool | None = None
    tile_icon: str | None = None
    description: str | None = None
    logo_path: str | None = None


class AppOut(BaseModel):
    slug: str
    label: str
    upstream_url: str
    realm_slug: str | None
    access_mode: str
    public_fqdn: str | None
    auth_mode: str
    sso_bridge: str = "trusted_headers"
    robotic_driver: str | None
    login_form_url: str | None = None
    login_username_field: str = "username"
    login_password_field: str = "password"
    login_extra_fields: str | None = None
    login_http_method: str = "POST"
    credential_mode: str = "shared"
    identity_format: str = "email"
    identity_password_session_cache: bool = False
    healthcheck_url: str | None
    enabled: bool
    allow_activesync: bool = False
    m2m_accept_basic: bool = False
    m2m_accept_bearer: bool = False
    m2m_bypass_paths: str | None = None
    m2m_bypass_long_timeout: bool = False
    sso_gated_paths: str | None = None
    upstream_tls_verify: bool = False
    tile_icon: str | None
    description: str | None = None
    logo_path: str | None = None

    model_config = {"from_attributes": True}


def _app_to_out(app: App) -> AppOut:
    return AppOut.model_validate(app)


def _get_app_or_404(db: Session, slug: str) -> App:
    app = db.query(App).filter_by(slug=slug).first()
    if not app:
        raise HTTPException(status_code=404, detail=f"App '{slug}' not found")
    return app


def get_app_by_slug_or_404(db: Session, slug: str) -> App:
    """Public lookup used by vault / robotic modules (avoids ad-hoc queries)."""
    return _get_app_or_404(db, slug)


def _client_ip(request: Request) -> str:
    return request.headers.get("X-Real-IP", request.client.host if request.client else "")


def _apps_visible_to_user(
    db: Session,
    user: UserContext,
    settings: Settings,
) -> list[App]:
    """
    Catalogue API visibility.

    Portal admins / break-glass (via is_portal_admin) see all enabled apps —
    same rule as Mes applications (``/apps``). End users see AccessGrant-effective
    apps only. Full admin CRUD remains on ``/admin/apps`` (HTML) and token-mutated
    ``router``.
    """
    if is_portal_admin(user, db, settings):
        apps = db.query(App).filter_by(enabled=True).order_by(App.label).all()
        return [a for a in apps if is_user_catalogue_mode(a.access_mode)]
    entries = get_effective_apps_for_user(
        db,
        keycloak_user_id=user.keycloak_user_id,
        group_names=user.groups,
        realm_slug=user.realm_slug,
    )
    return [e.app for e in entries]


@authenticated_router.get("", response_model=list[AppOut])
def list_apps(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    return [_app_to_out(app) for app in _apps_visible_to_user(db, user, settings)]


@authenticated_router.get(
    "/{slug}",
    response_model=AppOut,
    responses=_APP_NOT_FOUND,
)
def get_app(
    slug: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    app = _get_app_or_404(db, slug)
    if not app.enabled:
        raise HTTPException(status_code=404, detail=f"App '{slug}' not found")
    visible = {a.slug for a in _apps_visible_to_user(db, user, settings)}
    if app.slug not in visible:
        raise HTTPException(status_code=404, detail=f"App '{slug}' not found")
    return _app_to_out(app)


@router.post(
    "",
    response_model=AppOut,
    status_code=201,
    responses=_APP_CREATE_RESPONSES,
)
def create_app(
    body: AppCreate,
    request: Request,
    db: Session = Depends(get_db),
):
    existing = db.query(App).filter_by(slug=body.slug).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"App '{body.slug}' already exists")

    mode = normalize_access_mode(body.access_mode)
    field_errors = validate_app_access_fields(mode, body.upstream_url, body.public_fqdn)
    if field_errors:
        raise HTTPException(status_code=422, detail=field_errors)

    payload = body.model_dump()
    payload["access_mode"] = mode
    auth = normalize_auth_mode(payload.get("auth_mode"))
    payload["auth_mode"] = auth
    payload["sso_bridge"] = (
        normalize_sso_bridge(payload.get("sso_bridge"))
        if auth == "sso"
        else "trusted_headers"
    )
    payload["allow_activesync"], payload["activesync_device_control"] = (
        activesync_flags_for(
            mode,
            allow_activesync=payload.get("allow_activesync", False),
            device_control=payload.get("activesync_device_control", False),
        )
    )
    paths, path_errs = normalize_bypass_paths(payload.get("m2m_bypass_paths"))
    if path_errs:
        raise HTTPException(status_code=422, detail={"m2m_bypass_paths": path_errs})
    payload.update(
        m2m_flags_for(
            mode,
            m2m_accept_basic=payload.get("m2m_accept_basic", False),
            m2m_accept_bearer=payload.get("m2m_accept_bearer", False),
            m2m_bypass_paths=paths,
            m2m_bypass_long_timeout=payload.get("m2m_bypass_long_timeout", False),
        )
    )
    gated_paths, gated_errs = normalize_gated_paths(payload.get("sso_gated_paths"))
    if gated_errs:
        raise HTTPException(status_code=422, detail={"sso_gated_paths": gated_errs})
    payload.update(sso_gate_flags_for(mode, sso_gated_paths=gated_paths))
    _apply_upstream_tls_verify(payload, mode)
    payload["identity_password_session_cache"] = bool(
        payload.get("identity_password_session_cache")
    ) and payload.get("credential_mode") == "identite_utilisateur"
    app = App(**payload)
    db.add(app)
    db.commit()
    db.refresh(app)

    log_action(
        db,
        actor="system",
        action="app.create",
        target=f"app:{body.slug}",
        ip_address=_client_ip(request),
    )
    return _app_to_out(app)


def _apply_upstream_tls_verify(target: dict, mode: str) -> None:
    if mode == "sso_gate":
        target["upstream_tls_verify"] = False
    elif "upstream_tls_verify" in target:
        target["upstream_tls_verify"] = bool(target["upstream_tls_verify"])


def _apply_activesync_on_update(updates: dict, app: App, mode: str) -> None:
    if mode == "subdomain_proxy" and "allow_activesync" not in updates:
        return
    updates["allow_activesync"], updates["activesync_device_control"] = (
        activesync_flags_for(
            mode,
            allow_activesync=updates.get("allow_activesync", app.allow_activesync),
            device_control=updates.get(
                "activesync_device_control", app.activesync_device_control
            ),
        )
    )


_M2M_UPDATE_KEYS = (
    "m2m_accept_basic",
    "m2m_accept_bearer",
    "m2m_bypass_paths",
    "m2m_bypass_long_timeout",
)


def _apply_m2m_on_update(updates: dict, app: App, mode: str) -> dict | None:
    """Merge M2M flags into ``updates``. Return a 422 detail dict on path errors."""
    if mode == "subdomain_proxy" and not any(k in updates for k in _M2M_UPDATE_KEYS):
        return None
    raw_paths = updates.get("m2m_bypass_paths", app.m2m_bypass_paths)
    paths, path_errs = normalize_bypass_paths(raw_paths)
    if path_errs and "m2m_bypass_paths" in updates:
        return {"m2m_bypass_paths": path_errs}
    updates.update(
        m2m_flags_for(
            mode,
            m2m_accept_basic=updates.get(
                "m2m_accept_basic", getattr(app, "m2m_accept_basic", False)
            ),
            m2m_accept_bearer=updates.get(
                "m2m_accept_bearer", getattr(app, "m2m_accept_bearer", False)
            ),
            m2m_bypass_paths=paths,
            m2m_bypass_long_timeout=updates.get(
                "m2m_bypass_long_timeout",
                getattr(app, "m2m_bypass_long_timeout", False),
            ),
        )
    )
    return None


def _apply_sso_gate_on_update(updates: dict, app: App, mode: str) -> dict | None:
    """Merge the SSO-gated-paths field into ``updates``. 422 detail on path errors."""
    if mode == "public_proxy" and "sso_gated_paths" not in updates:
        return None
    raw_paths = updates.get("sso_gated_paths", app.sso_gated_paths)
    paths, path_errs = normalize_gated_paths(raw_paths)
    if path_errs and "sso_gated_paths" in updates:
        return {"sso_gated_paths": path_errs}
    updates.update(sso_gate_flags_for(mode, sso_gated_paths=paths))
    return None


def _apply_auth_bridge_on_update(updates: dict, app: App) -> None:
    if "auth_mode" not in updates and "sso_bridge" not in updates:
        return
    auth = normalize_auth_mode(updates.get("auth_mode", app.auth_mode))
    if "auth_mode" in updates:
        updates["auth_mode"] = auth
    updates["sso_bridge"] = (
        normalize_sso_bridge(updates.get("sso_bridge", getattr(app, "sso_bridge", None)))
        if auth == "sso"
        else "trusted_headers"
    )


@router.put(
    "/{slug}",
    response_model=AppOut,
    responses=_APP_UPDATE_RESPONSES,
)
def update_app(
    slug: str,
    body: AppUpdate,
    request: Request,
    db: Session = Depends(get_db),
):
    app = _get_app_or_404(db, slug)
    updates = body.model_dump(exclude_unset=True)
    mode = normalize_access_mode(updates.get("access_mode", app.access_mode))
    upstream = updates.get("upstream_url", app.upstream_url)
    fqdn = updates.get("public_fqdn", app.public_fqdn)
    field_errors = validate_app_access_fields(mode, upstream or "", fqdn)
    if field_errors:
        raise HTTPException(status_code=422, detail=field_errors)
    if "access_mode" in updates:
        updates["access_mode"] = mode
    _apply_activesync_on_update(updates, app, mode)
    m2m_err = _apply_m2m_on_update(updates, app, mode)
    if m2m_err:
        raise HTTPException(status_code=422, detail=m2m_err)
    gate_err = _apply_sso_gate_on_update(updates, app, mode)
    if gate_err:
        raise HTTPException(status_code=422, detail=gate_err)
    _apply_upstream_tls_verify(updates, mode)
    _apply_auth_bridge_on_update(updates, app)
    for key, value in updates.items():
        setattr(app, key, value)
    if app.credential_mode != "identite_utilisateur":
        app.identity_password_session_cache = False
    forget_if_disabled(db, app)
    app.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(app)

    log_action(
        db,
        actor="system",
        action="app.update",
        target=f"app:{slug}",
        details=updates,
        ip_address=_client_ip(request),
    )
    return _app_to_out(app)


@router.delete(
    "/{slug}",
    status_code=204,
    responses=_APP_NOT_FOUND,
)
def delete_app(
    slug: str,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    from app.admin.app_delete import purge_application

    app = _get_app_or_404(db, slug)
    summary = purge_application(db, app, settings=settings)
    db.commit()

    log_action(
        db,
        actor="system",
        action="app.delete",
        target=f"app:{slug}",
        details=summary,
        ip_address=_client_ip(request),
    )
