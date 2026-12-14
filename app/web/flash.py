"""Flash messages via signed cookie."""

import base64
import hashlib
import hmac
import json
from typing import Any

from fastapi import Request, Response

from app.access_modes import ACCESS_MODE_LABELS, ACCESS_MODES
from app.bastion.bastion_fields import (
    AUTH_MODE_LABELS,
    AUTH_MODES,
    CREDENTIAL_MODE_LABELS,
    CREDENTIAL_MODES,
    IDENTITY_FORMAT_LABELS,
    IDENTITY_FORMATS,
    SSO_BRIDGE_HELP,
    SSO_BRIDGE_LABELS,
    SSO_BRIDGES,
)
from app.robotic.robotic_session_cookies import (
    INJECTED_COOKIE_SCOPE_LABELS,
    INJECTED_COOKIE_SCOPES,
)
from app.web.csrf import make_csrf_token, portal_signing_secret

FLASH_COOKIE = "portal_flash"
FLASH_MAX_AGE = 30
_FLASH_B64_PREFIX = "b64."
_FLASH_COOKIE_FLAGS = {
    "httponly": True,
    "secure": True,
    "samesite": "lax",
    "path": "/",
}


def _encode_flash_cookie_value(signed: str) -> str:
    """Base64url keeps signed JSON out of CRS cookie inspection (ModSecurity)."""
    raw = base64.urlsafe_b64encode(signed.encode("utf-8")).decode("ascii")
    return f"{_FLASH_B64_PREFIX}{raw.rstrip('=')}"


def _decode_flash_cookie_value(raw: str) -> str | None:
    if raw.startswith(_FLASH_B64_PREFIX):
        body = raw[len(_FLASH_B64_PREFIX) :]
        pad = "=" * (-len(body) % 4)
        try:
            return base64.urlsafe_b64decode(body + pad).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
    return raw


def _sign(payload: str, secret: str) -> str:
    if not secret:
        return payload
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _unsign(signed: str, secret: str) -> str | None:
    if not secret or "." not in signed:
        return signed if signed else None
    payload, sig = signed.rsplit(".", 1)
    expected = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return payload


def get_flash_messages(request: Request, secret: str) -> list[dict[str, str]]:
    raw = request.cookies.get(FLASH_COOKIE)
    if not raw:
        return []
    signed = _decode_flash_cookie_value(raw)
    if not signed:
        return []
    payload = _unsign(signed, secret)
    if not payload:
        return []
    try:
        data = json.loads(payload)
        if isinstance(data, list):
            if data:
                # Consume once: render()/middleware must clear the cookie on the response.
                request.state.flash_consume = True
            return data
    except json.JSONDecodeError:
        pass
    return []


def set_flash(
    response: Response,
    messages: list[dict[str, str]],
    secret: str,
    *,
    secure: bool | None = None,
) -> None:
    payload = json.dumps(messages)
    signed = _sign(payload, secret)
    encoded = _encode_flash_cookie_value(signed)
    # ``secure`` kept for call-site overrides/tests; default matches portal sessions.
    flags = dict(_FLASH_COOKIE_FLAGS)
    if secure is not None:
        flags["secure"] = bool(secure)
    response.set_cookie(
        key=FLASH_COOKIE,
        value=encoded,
        max_age=FLASH_MAX_AGE,
        **flags,
    )


def clear_flash(response: Response) -> None:
    """Delete the flash cookie so the message is not shown on the next page."""
    response.delete_cookie(key=FLASH_COOKIE, **_FLASH_COOKIE_FLAGS)


def consume_flash_on_response(request: Request, response: Response) -> None:
    """If flash was read for this request, expire the cookie on the outgoing response."""
    if getattr(request.state, "flash_consume", False):
        clear_flash(response)


def flash_redirect(response: Response, message: str, category: str, secret: str) -> None:
    set_flash(response, [{"message": message, "category": category}], secret)


def flash_i18n(
    request: Request,
    response: Response,
    msgid: str,
    category: str,
    secret: str,
    **kwargs,
) -> None:
    """Flash a French msgid translated for the current request locale."""
    from app.i18n.helpers import request_t

    flash_redirect(response, request_t(request, msgid, **kwargs), category, secret)


def _resolve_branding_for_template(extra: dict[str, Any], db) -> Any:
    branding = extra.pop("branding", None)
    if branding is not None:
        return branding
    from app.branding import get_branding_settings

    if db is not None:
        return get_branding_settings(db)
    # Exception handlers / early paths may lack Depends(get_db).
    try:
        from app.database import SessionLocal

        tmp = SessionLocal()
        try:
            return get_branding_settings(tmp)
        finally:
            tmp.close()
    except Exception:
        return get_branding_settings(None)


def base_template_context(request: Request, settings: Any, app_version: str, **extra: Any) -> dict[str, Any]:
    from datetime import datetime, timezone

    secret = portal_signing_secret(settings)
    user = None
    is_admin = False
    realm_slug = settings.sso_portal_default_realm_slug

    from app.web.user_context import get_user_context

    # Prefer the request-scoped session (same DB as Depends(get_db) / tests).
    db = getattr(request.state, "db", None)
    ctx = get_user_context(request, settings, db=db)
    if ctx:
        user = ctx
        is_admin = ctx.is_admin
        realm_slug = ctx.realm_slug

    # Explicit overrides from callers (e.g. portal pages) win.
    if "is_admin" in extra:
        is_admin = bool(extra["is_admin"])

    messages = get_flash_messages(request, secret)
    branding = _resolve_branding_for_template(extra, db)

    from app.i18n.catalog import t as translate
    from app.i18n.helpers import build_js_catalog, localize_mapping
    from app.i18n.middleware import get_request_locale

    locale = get_request_locale(request)
    # Translate flash payloads at display time (msgid = French source).
    messages = [
        {
            "message": translate(str(m.get("message") or ""), locale),
            "category": m.get("category") or "info",
        }
        for m in messages
    ]

    mfa_grace_warning = getattr(request.state, "mfa_grace_warning", None) or extra.pop(
        "mfa_grace_warning", None
    )

    ctx_out = {
        "request": request,
        "current_user": user,
        "is_admin": is_admin,
        "is_portal_admin": is_admin,
        "realm_slug": realm_slug,
        "app_version": app_version,
        "messages": messages,
        "mfa_grace_warning": mfa_grace_warning,
        "csrf_token": make_csrf_token(request, portal_signing_secret(settings)),
        "hide_chrome": extra.pop("hide_chrome", False),
        "now": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "locale": locale,
        "i18n_catalog": build_js_catalog(locale),
        "access_modes": ACCESS_MODES,
        "access_mode_labels": localize_mapping(ACCESS_MODE_LABELS, locale),
        "auth_modes": AUTH_MODES,
        "auth_mode_labels": localize_mapping(AUTH_MODE_LABELS, locale),
        "sso_bridges": SSO_BRIDGES,
        "sso_bridge_labels": localize_mapping(SSO_BRIDGE_LABELS, locale),
        "sso_bridge_help": localize_mapping(SSO_BRIDGE_HELP, locale),
        "credential_modes": CREDENTIAL_MODES,
        "credential_mode_labels": localize_mapping(CREDENTIAL_MODE_LABELS, locale),
        "identity_formats": IDENTITY_FORMATS,
        "identity_format_labels": localize_mapping(IDENTITY_FORMAT_LABELS, locale),
        "injected_cookie_scopes": INJECTED_COOKIE_SCOPES,
        "injected_cookie_scope_labels": localize_mapping(
            INJECTED_COOKIE_SCOPE_LABELS, locale
        ),
        "portal_domain": getattr(settings, "portal_domain", "") or "",
        "branding": branding,
        **extra,
    }
    # Keep resolved admin flag even if a caller passed a stale is_admin in extras.
    ctx_out["is_admin"] = is_admin
    ctx_out["is_portal_admin"] = bool(extra.get("is_portal_admin", is_admin))

    # Sidebar badges: pending queue (users, domains, access requests, bastion accounts).
    _pending_keys = (
        "pending_users_nav_count",
        "pending_hosts_nav_count",
        "pending_devices_nav_count",
        "access_requests_nav_count",
        "bastion_accounts_nav_count",
        "dashboard_pending_total",
    )
    if any(k not in ctx_out for k in _pending_keys):
        counts = {
            "pending_users": 0,
            "pending_hosts": 0,
            "pending_devices": 0,
            "access_requests": 0,
            "bastion_accounts": 0,
            "total": 0,
        }
        if is_admin and db is not None and not ctx_out.get("hide_chrome"):
            try:
                from app.web.pending_queue_service import pending_nav_counts

                counts = pending_nav_counts(db)
            except Exception:
                pass
        ctx_out.setdefault("pending_users_nav_count", counts["pending_users"])
        ctx_out.setdefault("pending_hosts_nav_count", counts["pending_hosts"])
        ctx_out.setdefault("pending_devices_nav_count", counts["pending_devices"])
        ctx_out.setdefault("access_requests_nav_count", counts["access_requests"])
        ctx_out.setdefault("bastion_accounts_nav_count", counts["bastion_accounts"])
        ctx_out.setdefault("dashboard_pending_total", counts["total"])

    # Incident desk: « Support » link (portal topbar) + admin queue badge.
    ctx_out.setdefault("support_enabled", False)
    ctx_out.setdefault("tickets_open_nav_count", 0)
    if user is not None and db is not None:
        try:
            from app.ticketing.settings_service import ticketing_enabled

            ctx_out["support_enabled"] = ticketing_enabled(db)
            if ctx_out["support_enabled"] and is_admin and not ctx_out.get("hide_chrome"):
                from app.ticketing.service import open_ticket_count

                ctx_out["tickets_open_nav_count"] = open_ticket_count(db)
        except Exception:  # noqa: BLE001 — chrome must render without the desk
            pass

    # End-user AI companion: only for a logged-in, non break-glass session, and only
    # when the admin turned it on. Never raises (page renders as before on error).
    ctx_out["companion_on"] = False
    if user is not None and not getattr(user, "is_breakglass", False):
        try:
            from app.llm.service import companion_enabled

            ctx_out["companion_on"] = companion_enabled(settings, db)
        except Exception:  # noqa: BLE001
            ctx_out["companion_on"] = False

    return ctx_out
