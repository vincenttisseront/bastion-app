"""End-user portal — application launcher (/apps) and profile (/profile)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.access_modes import app_launch_url, uses_cookie_impersonation
from app.admin.activesync_devices import serialize_device
from app.audit import log_action
from app.database import get_db
from app.models import App
from app.rbac.effective_access_service import get_effective_apps_for_user
from app.request_client_ip import client_ip_from_request
from app.sso_settings import Settings, get_settings
from app.subdomain import activesync_device_service as device_service
from app.subdomain.activesync_device_service import DeviceDecisionError
from app.web.constants import APP_VERSION
from app.web.csrf import portal_signing_secret, verify_csrf_token
from app.web.flash import base_template_context, flash_redirect
from app.web.sessions_service import touch_app_session, touch_portal_session
from app.web.templates import render
from app.web.user_context import UserContext, is_portal_admin, require_user_enriched
from app.web.openapi_responses import RESP_403, RESP_404

router = APIRouter(tags=["portal"], dependencies=[Depends(require_user_enriched)])

_PATH_PROFILE_SECURITY = "/profile#section-security"
_PATH_PROFILE_DEVICES = "/profile#section-devices"
_MSG_APP_NOT_ACCESSIBLE = "App not accessible"

# Human-readable access status for end-user surfaces (never expose raw levels).
_ACCESS_STATUS = {
    "view": "Lecture seule",
    "launch": "Ouverture",
    "manage": "Gestion",
}


def _ctx(request: Request, settings: Settings, **extra):
    return base_template_context(request, settings, APP_VERSION, **extra)


def _client_ip(request: Request) -> str:
    return client_ip_from_request(request)


def _resolve_portal_admin(user: UserContext, db: Session, settings: Settings) -> bool:
    portal_admin = is_portal_admin(user, db, settings)
    if portal_admin:
        user.is_admin = True
    return portal_admin


def _portal_page_ctx(
    request: Request,
    settings: Settings,
    *,
    user: UserContext,
    portal_admin: bool,
    **extra,
) -> dict:
    """Build template context with is_admin always reflecting portal_admin resolution."""
    ctx = _ctx(
        request,
        settings,
        hide_chrome=True,
        is_admin=portal_admin,
        is_portal_admin=portal_admin,
        portal_user=user,
        **extra,
    )
    # Defend against base_template_context overwriting — keep resolved admin flag.
    ctx["is_admin"] = portal_admin
    ctx["is_portal_admin"] = portal_admin
    return ctx


def _effective_tiles(db: Session, user: UserContext) -> list[dict]:
    from app.bastion.bastion_fields import (
        normalize_credential_mode,
        resolve_identity_login_username,
    )
    from app.robotic.identity_password_cache import (
        is_enabled_for as is_identity_cache_enabled,
    )
    from app.vault.user_app_credential_service import (
        account_choice_payload,
        group_account_choices,
        needs_individual_credential_setup,
    )
    from app.web.app_logos import logo_public_url
    from app.web.portal_enrichment import enrich_tile

    entries = get_effective_apps_for_user(
        db,
        keycloak_user_id=user.keycloak_user_id,
        group_names=user.groups,
        realm_slug=user.realm_slug,
    )
    tiles: list[dict] = []
    for entry in entries:
        needs_credential_setup = needs_individual_credential_setup(
            db,
            entry.app,
            user.keycloak_user_id,
            group_names=user.groups,
            realm_slug=user.realm_slug,
        )
        can_launch = entry.can_launch and not needs_credential_setup
        cred_mode = normalize_credential_mode(entry.app.credential_mode)
        identity_login = ""
        if cred_mode == "identite_utilisateur":
            identity_login = resolve_identity_login_username(
                email=user.email,
                username=user.username,
                identity_format=getattr(entry.app, "identity_format", None),
            )
        # Several companies (groups) with their own shared account for this app:
        # the portal asks which one to open it with. Only cookie-impersonation
        # drivers log in per open; header drivers keep the priority rule.
        account_choices: list[dict] = []
        if can_launch and uses_cookie_impersonation(entry.app):
            account_choices = account_choice_payload(
                group_account_choices(
                    db,
                    entry.app,
                    user.keycloak_user_id,
                    group_names=user.groups,
                    realm_slug=user.realm_slug,
                )
            )
        tile = {
            "id": entry.app.id,
            "slug": entry.app.slug,
            "label": entry.app.label,
            "description": entry.app.description or "",
            "access_mode": entry.app.access_mode,
            "access_level": entry.access_level,
            "access_status": _ACCESS_STATUS.get(entry.access_level, "Accès"),
            "can_launch": can_launch,
            "needs_credential_setup": needs_credential_setup,
            "credential_mode": cred_mode,
            "identity_login": identity_login,
            "identity_cache_enabled": is_identity_cache_enabled(entry.app),
            "identity_cached": False,
            "launch_url": app_launch_url(entry.app),
            "account_choices": account_choices,
            "logo_url": logo_public_url(entry.app),
            "tile_icon": entry.app.tile_icon,
        }
        tiles.append(enrich_tile(entry.app, tile))
    return tiles


def _mark_identity_cached_tiles(
    db: Session, request: Request, user: UserContext, tiles: list[dict]
) -> None:
    """Flag identite_utilisateur tiles this browser can open without a prompt.

    Only a hint for the UI: the open endpoint re-checks and re-prompts on a miss.
    """
    from app.robotic import identity_password_cache as identity_cache

    ids = [t["id"] for t in tiles if t.get("identity_cache_enabled")]
    if not ids:
        return
    cached = identity_cache.cached_app_ids(
        db,
        cookie=identity_cache.cookie_from_request(request),
        user_key=identity_cache.identity_user_key(user),
        app_ids=ids,
    )
    for tile in tiles:
        tile["identity_cached"] = tile.get("id") in cached


def _account_console_url(db: Session, user: UserContext, settings: Settings) -> str | None:
    """Keycloak Account Console URL for the user's realm (self-service)."""
    if user.is_breakglass:
        return None
    from app.web.profile_security_service import user_home_realm

    realm = user_home_realm(db, user, settings)
    if realm is None or not realm.issuer_url:
        return None
    return f"{realm.issuer_url.rstrip('/')}/account/"


def _portal_activesync_context(db: Session, user: UserContext) -> dict:
    """Devices owned by the session identity + actionable pending for banners."""
    devices = device_service.devices_for_identities(
        db,
        user_keys=[user.email or "", user.username or ""],
        keycloak_user_id=user.keycloak_user_id,
    )
    devices = device_service.repair_domain_prefixed_user_keys(db, devices)
    device_service.link_devices_to_keycloak_user(
        db,
        devices=devices,
        keycloak_user_id=user.keycloak_user_id,
        realm_id=None,
    )
    app_ids = {d.application_id for d in devices if d.application_id is not None}
    apps_by_id = (
        {a.id: a for a in db.query(App).filter(App.id.in_(app_ids))} if app_ids else {}
    )
    rows = []
    pending_actionable = []
    for device in devices:
        if not device_service.device_owned_by_session(
            device,
            email=user.email,
            username=user.username,
            keycloak_user_id=user.keycloak_user_id,
        ):
            continue
        row = serialize_device(device, apps_by_id.get(device.application_id))
        rows.append(row)
        if row["status"] == "pending" and row.get("app_device_control"):
            pending_actionable.append(row)
    return {
        "activesync_devices": rows,
        "activesync_pending": pending_actionable,
        "activesync_pending_count": len(pending_actionable),
    }


@router.get("/apps")
def apps_portal(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    """User home: grid of applications the caller may access."""
    if user.is_breakglass:
        return RedirectResponse(url="/dashboard", status_code=302)

    touch_portal_session(db, user, _client_ip(request), request=request)
    portal_admin = _resolve_portal_admin(user, db, settings)
    tiles = _effective_tiles(db, user)
    _mark_identity_cached_tiles(db, request, user, tiles)
    from app.i18n.middleware import get_request_locale
    from app.web.portal_enrichment import build_apps_sections
    from app.web.portal_favorites import list_favorite_app_ids

    favorite_ids = list_favorite_app_ids(db, user.keycloak_user_id)
    fav_set = set(favorite_ids)
    for tile in tiles:
        tile["is_favorite"] = tile.get("id") in fav_set
    locale = get_request_locale(request)
    # No empty « Accès rapides » block: favourites appear first once there are some.
    sections = build_apps_sections(
        tiles, favorite_ids=favorite_ids, show_empty_favorites=False, locale=locale
    )
    as_ctx = _portal_activesync_context(db, user)
    return render(
        "portal/apps.html",
        **_portal_page_ctx(
            request,
            settings,
            user=user,
            portal_admin=portal_admin,
            apps=tiles,
            greeting_name=user.first_name,
            apps_sections=sections,
            **as_ctx,
        ),
    )


@router.get("/profile")
async def user_profile(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    """End-user profile: identity, app summary, Keycloak account security link."""
    touch_portal_session(db, user, _client_ip(request), request=request)
    portal_admin = _resolve_portal_admin(user, db, settings)
    tiles = _effective_tiles(db, user)
    account_url = _account_console_url(db, user, settings)
    as_ctx = _portal_activesync_context(db, user)
    from app.web.password_policy import MIN_PASSWORD_LEN, PASSWORD_POLICY_RULES
    from app.web.profile_security_service import (
        current_native_session,
        list_user_sso_sessions,
        password_self_service_available,
        self_service_security_available,
        session_list_summary,
    )

    password_change_available = password_self_service_available(db, user, settings)
    security_available = self_service_security_available(db, user, settings)
    current = current_native_session(request, db, settings)
    from starlette.concurrency import run_in_threadpool

    from app.auth.passkey_profile import passkey_profile_context

    passkey_ctx = await run_in_threadpool(
        passkey_profile_context, request, db, settings, user
    )
    sso_sessions: list = []
    if security_available:
        sso_sessions = await list_user_sso_sessions(
            db,
            user=user,
            settings=settings,
            current=current,
        )
    max_age = int(getattr(settings, "oidc_session_max_age", 43200) or 43200)
    session_ttl_hours = max(1, round(max_age / 3600))
    from app.i18n.catalog import t
    from app.i18n.middleware import get_request_locale

    locale = get_request_locale(request)
    from app.web.portal_public_links import profile_public_link_tiles

    linked_public_apps, available_public_apps = profile_public_link_tiles(
        db,
        settings,
        keycloak_user_id=user.keycloak_user_id,
    )
    return render(
        "portal/profile.html",
        **_portal_page_ctx(
            request,
            settings,
            user=user,
            portal_admin=portal_admin,
            apps=tiles,
            apps_preview=tiles[:6],
            linked_public_apps=linked_public_apps,
            available_public_apps=available_public_apps,
            account_url=account_url,
            role_label=t(
                "Administrateur" if portal_admin else "Utilisateur",
                locale,
            ),
            password_change_available=password_change_available,
            security_available=security_available,
            sso_sessions=sso_sessions,
            session_summary=session_list_summary(sso_sessions),
            session_ttl_hours=session_ttl_hours,
            min_password_len=MIN_PASSWORD_LEN,
            password_policy_rules=PASSWORD_POLICY_RULES,
            **passkey_ctx,
            **as_ctx,
        ),
    )


def _owned_device_or_404(db: Session, device_id: int, user: UserContext):
    from app.models import ActiveSyncDevice

    device = db.get(ActiveSyncDevice, device_id)
    if device is None or not device_service.device_owned_by_session(
        device,
        email=user.email,
        username=user.username,
        keycloak_user_id=user.keycloak_user_id,
    ):
        raise HTTPException(status_code=404, detail="Appareil introuvable")  # NOSONAR
    return device


def _require_portal_csrf(request: Request, settings: Settings, csrf_token: str) -> None:
    secret = portal_signing_secret(settings)
    if not verify_csrf_token(request, secret, csrf_token):
        raise HTTPException(status_code=403, detail="Jeton CSRF invalide")  # NOSONAR


@router.post(
    "/profile/activesync/devices/{device_id}/approve",
    responses=RESP_403 | RESP_404,
)
def portal_device_approve(
    device_id: int,
    request: Request,
    csrf_token: str = Form(""),
    friendly_name: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    _require_portal_csrf(request, settings, csrf_token)
    device = _owned_device_or_404(db, device_id, user)
    secret = portal_signing_secret(settings)
    response = RedirectResponse(url=_PATH_PROFILE_DEVICES, status_code=302)
    try:
        device_service.user_approve_device(
            db,
            device,
            actor=user.email or user.username or "user",
            friendly_name=friendly_name or None,
        )
    except DeviceDecisionError as exc:
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(
        response,
        "Appareil approuvé — la synchronisation peut reprendre dans quelques minutes.",
        "success",
        secret,
    )
    return response


@router.post(
    "/profile/activesync/devices/{device_id}/reject",
    responses=RESP_403 | RESP_404,
)
def portal_device_reject(
    device_id: int,
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    _require_portal_csrf(request, settings, csrf_token)
    device = _owned_device_or_404(db, device_id, user)
    secret = portal_signing_secret(settings)
    response = RedirectResponse(url=_PATH_PROFILE_DEVICES, status_code=302)
    try:
        device_service.user_reject_device(
            db, device, actor=user.email or user.username or "user"
        )
    except DeviceDecisionError as exc:
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(
        response,
        "Appareil refusé — s'il ne s'agissait pas de vous, changez votre mot de passe.",
        "success",
        secret,
    )
    return response


@router.post(
    "/profile/activesync/devices/{device_id}/revoke",
    responses=RESP_403 | RESP_404,
)
def portal_device_revoke(
    device_id: int,
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    _require_portal_csrf(request, settings, csrf_token)
    device = _owned_device_or_404(db, device_id, user)
    secret = portal_signing_secret(settings)
    response = RedirectResponse(url=_PATH_PROFILE_DEVICES, status_code=302)
    try:
        device_service.user_revoke_device(
            db, device, actor=user.email or user.username or "user"
        )
    except DeviceDecisionError as exc:
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(
        response,
        "Appareil révoqué — la synchronisation sera refusée à la prochaine tentative.",
        "success",
        secret,
    )
    return response


@router.post("/profile/password", responses=RESP_403)
async def profile_change_password(
    request: Request,
    csrf_token: str = Form(""),
    current_password: str = Form(""),
    new_password: str = Form(""),
    confirm_password: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    from app.web.profile_security_service import (
        ProfileSecurityError,
        change_own_password,
        password_self_service_available,
    )

    _require_portal_csrf(request, settings, csrf_token)
    secret = portal_signing_secret(settings)
    response = RedirectResponse(url=_PATH_PROFILE_SECURITY, status_code=302)
    if not password_self_service_available(db, user, settings):
        flash_redirect(response, "Changement de mot de passe indisponible.", "error", secret)
        return response
    actor = user.email or user.username or "user"
    try:
        await change_own_password(
            db,
            user=user,
            settings=settings,
            current_password=current_password,
            new_password=new_password,
            confirm_password=confirm_password,
            actor=actor,
            ip_address=_client_ip(request),
        )
    except ProfileSecurityError as exc:
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(response, "Mot de passe mis à jour.", "success", secret)
    return response


@router.post("/profile/sessions/revoke", responses=RESP_403)
async def profile_revoke_session(
    request: Request,
    csrf_token: str = Form(""),
    session_kind: str = Form(""),
    session_id: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    from app.web.profile_security_service import (
        ProfileSecurityError,
        current_native_session,
        revoke_own_keycloak_session,
        revoke_own_native_session,
        self_service_security_available,
    )

    _require_portal_csrf(request, settings, csrf_token)
    secret = portal_signing_secret(settings)
    response = RedirectResponse(url=_PATH_PROFILE_SECURITY, status_code=302)
    if not self_service_security_available(db, user, settings):
        flash_redirect(response, "Révocation indisponible.", "error", secret)
        return response
    actor = user.email or user.username or "user"
    kind = (session_kind or "").strip()
    sid = (session_id or "").strip()
    current = current_native_session(request, db, settings)
    try:
        if kind == "keycloak":
            await revoke_own_keycloak_session(
                db,
                user=user,
                settings=settings,
                session_id=sid,
                actor=actor,
                ip_address=_client_ip(request),
            )
        elif kind == "portal_native":
            revoke_own_native_session(
                db,
                user=user,
                jti=sid,
                current_jti=current.jti if current else None,
                actor=actor,
                ip_address=_client_ip(request),
            )
        else:
            raise ProfileSecurityError("Session introuvable.")
    except ProfileSecurityError as exc:
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(response, "Session révoquée.", "success", secret)
    return response


@router.post("/profile/sessions/revoke-others", responses=RESP_403)
async def profile_revoke_other_sessions(
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    from app.web.profile_security_service import (
        ProfileSecurityError,
        current_native_session,
        revoke_all_other_sessions,
        self_service_security_available,
    )

    _require_portal_csrf(request, settings, csrf_token)
    secret = portal_signing_secret(settings)
    response = RedirectResponse(url=_PATH_PROFILE_SECURITY, status_code=302)
    if not self_service_security_available(db, user, settings):
        flash_redirect(response, "Révocation indisponible.", "error", secret)
        return response
    actor = user.email or user.username or "user"
    try:
        count = await revoke_all_other_sessions(
            db,
            user=user,
            settings=settings,
            current=current_native_session(request, db, settings),
            actor=actor,
            ip_address=_client_ip(request),
        )
    except ProfileSecurityError as exc:
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(
        response,
        f"{count} session{'s' if count != 1 else ''} révoquée{'s' if count != 1 else ''}.",
        "success",
        secret,
    )
    return response


@router.post("/api/apps/{app_id}/launch-ping")
def app_launch_ping(
    app_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: UserContext = Depends(require_user_enriched),
):
    """Fire-and-forget audit when the user clicks Open on a tile."""
    match = _accessible_app_or_error(db, user, app_id)
    if match is None:
        return JSONResponse({"ok": False, "detail": _MSG_APP_NOT_ACCESSIBLE}, status_code=404)
    if not match.can_launch:
        return JSONResponse({"ok": False, "detail": "Launch not allowed"}, status_code=403)

    log_action(
        db,
        actor=user.email or user.username,
        action="app_launch",
        target=match.app.slug,
        details={
            "application_id": match.app.id,
            "app_slug": match.app.slug,
            "app_label": match.app.label,
            "access_level": match.access_level,
            "sources": match.sources,
            "grant_ids": match.grant_ids,
        },
        ip_address=_client_ip(request),
    )
    touch_app_session(db, user, match.app, _client_ip(request), request=request)
    return {"ok": True}


def _accessible_app_or_error(db: Session, user: UserContext, app_id: int):
    entries = get_effective_apps_for_user(
        db,
        keycloak_user_id=user.keycloak_user_id,
        group_names=user.groups,
        realm_slug=user.realm_slug,
    )
    return next((e for e in entries if e.app.id == app_id), None)


@router.post("/api/apps/{app_id}/favorite")
def app_favorite_add(
    app_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: UserContext = Depends(require_user_enriched),
):
    """Pin an accessible app into Accès rapides."""
    from app.web.portal_favorites import FavoriteError, add_favorite

    match = _accessible_app_or_error(db, user, app_id)
    if match is None:
        return JSONResponse({"ok": False, "detail": _MSG_APP_NOT_ACCESSIBLE}, status_code=404)
    try:
        created = add_favorite(
            db,
            keycloak_user_id=user.keycloak_user_id,
            application_id=app_id,
            actor=user.email or user.username or "user",
            ip_address=_client_ip(request),
        )
    except FavoriteError as exc:
        return JSONResponse({"ok": False, "detail": str(exc)}, status_code=400)
    return {"ok": True, "favorited": True, "created": created}


@router.delete("/api/apps/{app_id}/favorite")
def app_favorite_remove(
    app_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: UserContext = Depends(require_user_enriched),
):
    """Unpin an app from Accès rapides."""
    from app.web.portal_favorites import FavoriteError, remove_favorite

    match = _accessible_app_or_error(db, user, app_id)
    if match is None:
        return JSONResponse({"ok": False, "detail": _MSG_APP_NOT_ACCESSIBLE}, status_code=404)
    try:
        removed = remove_favorite(
            db,
            keycloak_user_id=user.keycloak_user_id,
            application_id=app_id,
            actor=user.email or user.username or "user",
            ip_address=_client_ip(request),
        )
    except FavoriteError as exc:
        return JSONResponse({"ok": False, "detail": str(exc)}, status_code=400)
    return {"ok": True, "favorited": False, "removed": removed}


@router.post("/api/apps/{app_id}/public-link")
def app_public_link_add(
    app_id: int,
    request: Request,
    path: str | None = None,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    """Pin a managed-domain public_proxy app on Mon profil → Mes liens.

    ``path`` is an optional sub-path shortcut (e.g. ``/admin/``) on the app's
    public FQDN; left empty, the pin points at the site root.
    """
    from app.web.portal_public_links import PublicLinkError, add_public_link

    try:
        created = add_public_link(
            db,
            settings,
            keycloak_user_id=user.keycloak_user_id,
            application_id=app_id,
            actor=user.email or user.username or "user",
            path=path,
            ip_address=_client_ip(request),
        )
    except PublicLinkError as exc:
        return JSONResponse({"ok": False, "detail": str(exc)}, status_code=400)
    return {"ok": True, "linked": True, "created": created}


# Under /api/apps/ (not /api/public-links/) so nginx keeps FastAPI JSON errors and
# CRS off, like the add route — location / would rewrite 4xx and may block DELETE.
@router.delete("/api/apps/public-links/{link_id}")
def public_link_remove(
    link_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: UserContext = Depends(require_user_enriched),
):
    """Remove one of the caller's Mes liens shortcuts."""
    from app.web.portal_public_links import PublicLinkError, remove_public_link

    try:
        removed = remove_public_link(
            db,
            keycloak_user_id=user.keycloak_user_id,
            link_id=link_id,
            actor=user.email or user.username or "user",
            ip_address=_client_ip(request),
        )
    except PublicLinkError as exc:
        return JSONResponse({"ok": False, "detail": str(exc)}, status_code=400)
    return {"ok": True, "linked": False, "removed": removed}


_MSG_LINK_NOT_FOUND = "Lien introuvable"


@router.post("/api/apps/public-links/{link_id}/logo", responses=RESP_404)
async def public_link_logo_upload(
    link_id: int,
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: UserContext = Depends(require_user_enriched),
):
    """Set / replace a shortcut's thumbnail. PNG/JPEG/WEBP, max 512 KB."""
    from app.web.portal_public_links import get_owned_link
    from app.web.user_link_logos import (
        MAX_LOGO_BYTES,
        LogoValidationError,
        link_logo_public_url,
        save_link_logo,
    )

    link = get_owned_link(db, keycloak_user_id=user.keycloak_user_id, link_id=link_id)
    if link is None:
        return JSONResponse({"ok": False, "detail": _MSG_LINK_NOT_FOUND}, status_code=404)
    raw = await file.read(MAX_LOGO_BYTES + 1)
    try:
        save_link_logo(link, raw)
    except LogoValidationError as exc:
        return JSONResponse({"ok": False, "detail": str(exc)}, status_code=400)
    db.commit()
    log_action(
        db,
        actor=user.email or user.username or "user",
        action="portal.public_link_logo_updated",
        target=(link.app.slug if link.app else str(link.application_id)),
        details={"application_id": link.application_id, "link_id": link.id},
        ip_address=_client_ip(request),
    )
    return {"ok": True, "logo_url": link_logo_public_url(link)}


@router.delete("/api/apps/public-links/{link_id}/logo", responses=RESP_404)
def public_link_logo_delete(
    link_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: UserContext = Depends(require_user_enriched),
):
    """Drop a shortcut's thumbnail (falls back to the app's catalogue logo)."""
    from app.web.portal_public_links import get_owned_link
    from app.web.user_link_logos import clear_link_logo

    link = get_owned_link(db, keycloak_user_id=user.keycloak_user_id, link_id=link_id)
    if link is None:
        return JSONResponse({"ok": False, "detail": _MSG_LINK_NOT_FOUND}, status_code=404)
    clear_link_logo(link)
    db.commit()
    log_action(
        db,
        actor=user.email or user.username or "user",
        action="portal.public_link_logo_removed",
        target=(link.app.slug if link.app else str(link.application_id)),
        details={"application_id": link.application_id, "link_id": link.id},
        ip_address=_client_ip(request),
    )
    return {"ok": True}


@router.get("/media/user-link-logos/{filename}", responses=RESP_404)
def serve_user_link_logo(
    filename: str,
    db: Session = Depends(get_db),
    user: UserContext = Depends(require_user_enriched),
):
    """Serve a shortcut thumbnail to its owner only (personal, unlike app logos)."""
    from app.models import UserPublicAppLink
    from app.web.user_link_logos import (
        logo_filename,
        media_type_for_filename,
        resolve_link_logo_file,
    )

    safe = logo_filename(filename)
    kid = (user.keycloak_user_id or "").strip()
    if safe is None or safe != filename or not kid:
        raise HTTPException(status_code=404, detail="Not found")
    owned = (
        db.query(UserPublicAppLink.id)
        .filter_by(keycloak_user_id=kid, logo_path=safe)
        .first()
    )
    path = resolve_link_logo_file(safe) if owned is not None else None
    if path is None:
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(
        path,
        media_type=media_type_for_filename(safe),
        headers={"Cache-Control": "private, max-age=604800"},
    )
