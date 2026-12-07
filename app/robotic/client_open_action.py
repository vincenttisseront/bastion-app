"""Client open action — GET /api/internal/impersonate/{slug} + identity POST."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from app.admin.throttling import (
    check_identity_attempt_block,
    clear_identity_failures,
    record_identity_failure,
)
from app.audit import log_action
from app.bastion.bastion_fields import (
    normalize_credential_mode,
    resolve_identity_login_username,
)
from app.bastion.upstream_tls import resolve_upstream_tls_verify
from app.database import get_db
from app.rbac.effective_access_service import user_can_launch_application
from app.request_client_ip import client_ip_from_request
from app.robotic import identity_password_cache as identity_cache
from app.robotic.impersonate_service import (
    ImpersonationCredentialRequiredError,
    ImpersonationError,
    ImpersonationGroupCredentialExcludedError,
    ImpersonationIdentityAuthError,
    ImpersonationPasswordRequiredError,
    ImpersonationTechnicalError,
    get_basic_auth_header,
    get_wsse_header,
    impersonate,
)
from app.robotic.robotic_session_cookies import (
    build_crushftp_response_cookies,
    build_response_cookies,
    needs_session_cookie_hop,
)
from app.robotic.session_cookie_hop import (
    attach_session_hop_portal_cookies,
    session_hop_url,
)
from app.sso_settings import Settings, get_settings
from app.subdomain.subdomain_service import get_app_by_slug
from app.testing_framework.throttle import throttle_retry_after_key
from app.vault.user_app_credential_service import (
    account_choice_payload,
    group_account_choices,
)
from app.web.flash import flash_redirect
from app.web.sessions_service import app_cookie_diagnostics, touch_app_session
from app.web.user_context import UserContext, require_user_enriched
from app.web.csrf import portal_signing_secret

_MIME_JSON = 'application/json'

logger = logging.getLogger(__name__)

router = APIRouter(tags=["robotic"], dependencies=[Depends(require_user_enriched)])

_APPS_CATALOGUE = "/apps"
# Query parameter carrying the group shared account picked in the portal.
_ACCOUNT_PARAM = "account"


def _client_ip(request: Request) -> str:
    return client_ip_from_request(request)


def _browser_fingerprint_headers(request: Request) -> dict[str, str]:
    """Forward UA / Accept-Language so upstream BrowserFingerprint matches the user."""
    out: dict[str, str] = {}
    ua = request.headers.get("user-agent")
    if ua:
        out["user-agent"] = ua
    lang = request.headers.get("accept-language")
    if lang:
        out["accept-language"] = lang
    return out


def _oidc_login_username(
    user: UserContext,
    identity_format: str | None = "email",
    *,
    email: str | None = None,
) -> str:
    """OIDC session → LDAPS/robotic login (default: full email/UPN like sessions)."""
    return resolve_identity_login_username(
        email=email if email is not None else user.email,
        username=user.username,
        identity_format=identity_format,
    )


def _identity_user_key(user: UserContext) -> str:
    return identity_cache.identity_user_key(user)


def _wants_json(request: Request) -> bool:
    """True for API/JSON clients; False for HTML form top-level navigations."""
    content_type = (request.headers.get("content-type") or "").lower()
    if _MIME_JSON in content_type:
        return True
    accept = (request.headers.get("accept") or "").lower()
    if _MIME_JSON in accept and "text/html" not in accept:
        return True
    return False


def _flash_secret(settings: Settings) -> str:
    return portal_signing_secret(settings)


@dataclass(frozen=True)
class _IdentityForm:
    """open-with-identity body. ``password`` is never logged."""

    password: str = ""
    # Keep the typed password for the portal session (app must allow it).
    remember: bool = False
    # Tile believed a cached password exists: on a miss, re-prompt instead of erroring.
    use_cached: bool = False


_TRUTHY = frozenset({"1", "on", "true", "yes"})


def _truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in _TRUTHY


async def _read_identity_form(request: Request) -> _IdentityForm:
    """Form POST (preferred) or JSON body."""
    content_type = (request.headers.get("content-type") or "").lower()
    if _MIME_JSON in content_type:
        try:
            payload = await request.json()
        except Exception:
            return _IdentityForm()
        if not isinstance(payload, dict):
            return _IdentityForm()
        source = payload
    else:
        source = await request.form()
    return _IdentityForm(
        password=str(source.get("password") or ""),
        remember=_truthy(source.get("remember")),
        use_cached=_truthy(source.get("use_cached")),
    )


def _check_app_rbac(
    db: Session,
    slug: str,
    user: UserContext,
    *,
    request: Request,
    settings: Settings,
) -> JSONResponse | None:
    """Authorize robotic open / header endpoints via AccessGrant launch+.

    The admin bypass requires the admin MFA gate (same as ``/admin``); an admin
    whose challenge is pending falls back to the regular AccessGrant check.
    """
    app = get_app_by_slug(db, slug)
    if app is None:
        return JSONResponse({"detail": f"App '{slug}' not found"}, status_code=404)
    if user.is_admin:
        from app.auth.mfa_gate import admin_mfa_satisfied

        if admin_mfa_satisfied(request, user, db, settings):
            return None
    if not user_can_launch_application(
        db,
        application_id=app.id,
        keycloak_user_id=user.keycloak_user_id,
        group_names=user.groups,
        realm_slug=user.realm_slug,
    ):
        return JSONResponse(
            {"detail": "Access denied to this application"},
            status_code=403,
        )
    return None


def _impersonation_error_payload(exc: ImpersonationError) -> tuple[dict, int]:
    if isinstance(exc, ImpersonationCredentialRequiredError):
        return (
            {
                "error": ImpersonationCredentialRequiredError.error_code,
                "message": ImpersonationCredentialRequiredError.user_message,
            },
            409,
        )
    if isinstance(exc, ImpersonationGroupCredentialExcludedError):
        return (
            {
                "error": ImpersonationGroupCredentialExcludedError.error_code,
                "message": ImpersonationGroupCredentialExcludedError.user_message,
            },
            409,
        )
    if isinstance(exc, ImpersonationPasswordRequiredError):
        return (
            {
                "error": ImpersonationPasswordRequiredError.error_code,
                "message": ImpersonationPasswordRequiredError.user_message,
            },
            400,
        )
    if isinstance(exc, ImpersonationIdentityAuthError):
        return (
            {
                "error": ImpersonationIdentityAuthError.error_code,
                "message": ImpersonationIdentityAuthError.user_message,
            },
            403,
        )
    if isinstance(exc, ImpersonationTechnicalError):
        return (
            {
                "error": ImpersonationTechnicalError.error_code,
                "message": ImpersonationTechnicalError.user_message,
            },
            502,
        )
    message = str(exc)
    status = 502
    if "No active credential" in message or "No credential" in message:
        status = 404
    elif "encryption" in message.lower() or "Fernet" in message or "PORTAL_SECRET" in message:
        status = 503
    elif "not found" in message.lower():
        status = 404
    elif "not configured" in message.lower() or "Basic Auth" in message:
        status = 400
    return {"ok": False, "error": message}, status


def _impersonation_error_response(
    exc: ImpersonationError,
    *,
    request: Request | None = None,
    settings: Settings | None = None,
) -> Response:
    payload, status = _impersonation_error_payload(exc)
    if request is not None and settings is not None and not _wants_json(request):
        message = payload.get("message") or payload.get("error") or str(exc)
        return _identity_error_redirect(settings=settings, message=str(message))
    return JSONResponse(payload, status_code=status)


def _identity_error_redirect(
    *,
    settings: Settings,
    message: str,
) -> RedirectResponse:
    """Top-level form POSTs cannot consume JSON — flash + return to catalogue."""
    response = RedirectResponse(url=_APPS_CATALOGUE, status_code=303)
    flash_redirect(response, message, "error", _flash_secret(settings))
    return response


def _identity_error_response(
    request: Request,
    *,
    settings: Settings,
    message: str,
    json_payload: dict | None = None,
    json_status: int = 400,
) -> Response:
    if _wants_json(request):
        return JSONResponse(
            json_payload or {"error": "error", "message": message},
            status_code=json_status,
        )
    return _identity_error_redirect(settings=settings, message=message)


def _touch_open_session(
    result,
    *,
    _settings: Settings,
    db: Session,
    user: UserContext,
    request: Request,
    slug: str,
) -> None:
    app = get_app_by_slug(db, slug)
    if app is None:
        return
    verify_host = None
    if result.driver == "crushftp" and result.mode == "subdomain":
        verify_host = (result.fqdn or "").strip() or None
    touch_app_session(
        db,
        user,
        app,
        _client_ip(request),
        details=app_cookie_diagnostics(
            result.cookies,
            credential_source=result.credential_source,
            robotic_username=result.robotic_username,
            driver=result.driver,
            request=request,
            app_label=app.label,
            verify_base_url=result.login_base_url,
            upstream_tls_verify=resolve_upstream_tls_verify(app),
            verify_host=verify_host,
        ),
    )


def _attach_robotic_cookies(response: Response, result, *, settings: Settings) -> None:
    scope = getattr(result, "injected_cookie_scope", None)
    if result.use_crushftp_cookies:
        build_crushftp_response_cookies(
            response,
            result.cookies,
            mode=result.mode,
            slug=result.slug,
            fqdn=result.fqdn,
            portal_domain=settings.portal_domain,
            scope=scope,
        )
    else:
        build_response_cookies(
            response,
            result.cookies,
            mode=result.mode,
            slug=result.slug,
            fqdn=result.fqdn,
            portal_domain=settings.portal_domain,
            scope=scope,
        )


def _hop_cookies_for_result(result) -> dict[str, str]:
    if result.use_crushftp_cookies:
        return {
            k: result.cookies[k]
            for k in ("CrushAuth", "currentAuth")
            if result.cookies.get(k)
        }
    return dict(result.cookies)


def _uses_session_cookie_hop(result) -> bool:
    """Subdomain + host_only -> hop onto the app FQDN (any driver)."""
    return needs_session_cookie_hop(
        result.mode,
        result.fqdn,
        scope=getattr(result, "injected_cookie_scope", None),
    )


def _cookie_redirect(
    result,
    *,
    settings: Settings,
    db: Session,
    user: UserContext,
    request: Request,
    slug: str,
    status_code: int = 302,
) -> RedirectResponse:
    _touch_open_session(
        result, _settings=settings, db=db, user=user, request=request, slug=slug
    )
    if _uses_session_cookie_hop(result):
        hop = session_hop_url(result.fqdn)
        logger.info(
            "robotic open → session cookie hop slug=%s fqdn=%s hop=%s",
            result.slug,
            result.fqdn,
            hop,
        )
        response = RedirectResponse(
            url=hop,
            status_code=status_code,
        )
        attach_session_hop_portal_cookies(
            response,
            cookies=_hop_cookies_for_result(result),
            target_url=result.target_url,
            slug=result.slug,
            fqdn=result.fqdn,
            settings=settings,
        )
        return response
    response = RedirectResponse(url=result.target_url, status_code=status_code)
    _attach_robotic_cookies(response, result, settings=settings)
    return response


def _cookie_json_open(
    result,
    *,
    settings: Settings,
    db: Session,
    user: UserContext,
    request: Request,
    slug: str,
) -> JSONResponse:
    """JSON success for API clients — Set-Cookie + target_url."""
    _touch_open_session(
        result, _settings=settings, db=db, user=user, request=request, slug=slug
    )
    if _uses_session_cookie_hop(result):
        response = JSONResponse(
            {
                "ok": True,
                "target_url": session_hop_url(result.fqdn),
                "slug": result.slug,
            }
        )
        attach_session_hop_portal_cookies(
            response,
            cookies=_hop_cookies_for_result(result),
            target_url=result.target_url,
            slug=result.slug,
            fqdn=result.fqdn,
            settings=settings,
        )
        return response
    response = JSONResponse(
        {
            "ok": True,
            "target_url": result.target_url,
            "slug": result.slug,
        }
    )
    _attach_robotic_cookies(response, result, settings=settings)
    return response


def _parse_account_id(raw: str | None) -> int | None:
    value = (raw or "").strip()
    if not value.isdigit():
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _account_prompt_url(slug: str) -> str:
    return f"{_APPS_CATALOGUE}?{urlencode({'account_prompt': slug})}"


def _chosen_group_account(
    db: Session, app, user: UserContext, request: Request
) -> tuple[int | None, list]:
    """Return ``(group_credential_id, choices)`` for this open.

    ``choices`` is non-empty only when the user holds several group shared
    accounts for the app. Then ``group_credential_id`` is the ``?account=``
    value if it names one of them, else ``None`` (the user must pick).
    """
    choices = group_account_choices(
        db,
        app,
        user.keycloak_user_id,
        group_names=user.groups,
        realm_slug=user.realm_slug,
    )
    if not choices:
        return None, []
    picked = _parse_account_id(request.query_params.get(_ACCOUNT_PARAM))
    if picked is not None and picked in {c.id for c in choices}:
        return picked, choices
    return None, choices


def _account_choice_required(request: Request, slug: str, choices: list) -> Response:
    """Several group accounts and none picked: ask the user in the portal."""
    if _wants_json(request):
        return JSONResponse(
            {
                "error": "account_choice_required",
                "message": "Choisissez le compte avec lequel ouvrir cette application.",
                "choices": account_choice_payload(choices),
            },
            status_code=409,
        )
    return RedirectResponse(url=_account_prompt_url(slug), status_code=303)


@router.get("/api/internal/impersonate/{slug}")
async def client_impersonate(
    slug: str,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    denied = _check_app_rbac(db, slug, user, request=request, settings=settings)
    if denied is not None:
        return denied

    app = get_app_by_slug(db, slug)
    if app is not None and normalize_credential_mode(app.credential_mode) == "identite_utilisateur":
        return JSONResponse(
            {
                "error": ImpersonationPasswordRequiredError.error_code,
                "message": ImpersonationPasswordRequiredError.user_message,
            },
            status_code=400,
        )

    group_credential_id, choices = (
        _chosen_group_account(db, app, user, request) if app is not None else (None, [])
    )
    if choices and group_credential_id is None:
        return _account_choice_required(request, slug, choices)

    try:
        result = await impersonate(
            db,
            slug,
            settings,
            actor=user.email or user.username,
            ip_address=_client_ip(request),
            keycloak_user_id=user.keycloak_user_id,
            group_names=user.groups,
            realm_slug=user.realm_slug,
            client_headers=_browser_fingerprint_headers(request),
            group_credential_id=group_credential_id,
        )
    except ImpersonationError as exc:
        return _impersonation_error_response(exc, request=request, settings=settings)

    return _cookie_redirect(
        result, settings=settings, db=db, user=user, request=request, slug=slug
    )


@router.post("/api/apps/{slug}/open-with-identity")
async def open_with_identity(
    slug: str,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    """
    Open an app in identite_utilisateur mode.

    Prefer a real HTML form POST (top-level navigation): browsers honor
    Set-Cookie Domain=parent only on document navigations, not fetch/XHR.
    Success → 303 + Set-Cookie + Location. Errors → flash + 303 /apps
    (JSON only when the client posts application/json).
    """
    wants_json = _wants_json(request)

    denied_resp = _open_identity_rbac_denied(
        db, slug, user, request=request, settings=settings, wants_json=wants_json
    )
    if denied_resp is not None:
        return denied_resp

    app = get_app_by_slug(db, slug)
    if app is None or not app.enabled:
        return _identity_error_response(
            request,
            settings=settings,
            message="Application introuvable.",
            json_payload={"detail": f"App '{slug}' not found"},
            json_status=404,
        )
    if normalize_credential_mode(app.credential_mode) != "identite_utilisateur":
        return _identity_error_response(
            request,
            settings=settings,
            message="Cette application n'accepte pas ce mode d'ouverture.",
            json_payload={
                "detail": "This application is not configured for identity password mode"
            },
            json_status=400,
        )

    user_key = _identity_user_key(user)
    blocked = _open_identity_rate_blocked(
        db, slug, user, user_key=user_key, request=request, settings=settings, wants_json=wants_json
    )
    if blocked is not None:
        return blocked

    username = _oidc_login_username(user, getattr(app, "identity_format", None))
    if not username:
        message = "Identité utilisateur indisponible. Reconnectez-vous au portail."
        return _identity_error_response(
            request,
            settings=settings,
            message=message,
            json_payload={"error": "identity_unavailable", "message": message},
            json_status=400,
        )

    form = await _read_identity_form(request)
    cache = _IdentityCacheCtx.for_request(request, app, user=user, login_username=username)
    password = form.password
    if not password and cache.enabled:
        password = identity_cache.recall_password(
            db,
            settings,
            cookie=cache.cookie,
            app=app,
            user_key=cache.user_key,
            login_username=username,
        ) or ""
        cache.from_cache = bool(password)
    if not password:
        return _identity_password_missing(
            request, settings=settings, slug=slug, re_prompt=form.use_cached
        )

    try:
        result = await impersonate(
            db,
            slug,
            settings,
            actor=user.email or user.username,
            ip_address=_client_ip(request),
            keycloak_user_id=user.keycloak_user_id,
            group_names=user.groups,
            realm_slug=user.realm_slug,
            ephemeral_username=username,
            ephemeral_password=password,
            client_headers=_browser_fingerprint_headers(request),
        )
    except ImpersonationTechnicalError as exc:
        # Upstream down / misconfigured: the cached password is still good.
        payload, status = _impersonation_error_payload(exc)
        return _identity_error_response(
            request,
            settings=settings,
            message=payload.get("message") or ImpersonationTechnicalError.user_message,
            json_payload=payload,
            json_status=status,
        )
    except ImpersonationError as exc:
        record_identity_failure(slug, user_key)
        return _identity_auth_failure(
            exc, request=request, settings=settings, db=db, slug=slug, cache=cache
        )

    clear_identity_failures(slug, user_key)

    # Top-level navigation (form POST) — 303 so Domain=parent is honored by browsers.
    # JSON clients keep the previous contract for automated tests/API callers.
    if wants_json:
        response: Response = _cookie_json_open(
            result, settings=settings, db=db, user=user, request=request, slug=slug
        )
    else:
        response = _cookie_redirect(
            result,
            settings=settings,
            db=db,
            user=user,
            request=request,
            slug=slug,
            status_code=303,
        )
    try:
        _identity_cache_after_success(
            response,
            db=db,
            settings=settings,
            cache=cache,
            remember=form.remember,
            password=password,
        )
    finally:
        password = ""
    return response


@dataclass
class _IdentityCacheCtx:
    """Per-request view of the identite_utilisateur session cache."""

    app: object
    enabled: bool
    cookie: identity_cache.CacheCookie | None
    user_key: str
    user_email: str
    login_username: str
    from_cache: bool = False

    @classmethod
    def for_request(
        cls, request: Request, app, *, user: UserContext, login_username: str
    ) -> _IdentityCacheCtx:
        enabled = identity_cache.is_enabled_for(app)
        return cls(
            app=app,
            enabled=enabled,
            cookie=identity_cache.cookie_from_request(request) if enabled else None,
            user_key=_identity_user_key(user),
            user_email=user.email or "",
            login_username=login_username,
        )


def _identity_prompt_url(slug: str, reason: str) -> str:
    return f"{_APPS_CATALOGUE}?{urlencode({'identity_prompt': slug, 'identity_reason': reason})}"


def _identity_password_missing(
    request: Request, *, settings: Settings, slug: str, re_prompt: bool
) -> Response:
    """No typed password and no usable cache entry."""
    message = "Mot de passe requis."
    if re_prompt and not _wants_json(request):
        # The tile expected a cached password (expired, logged out elsewhere):
        # back to the catalogue with the password prompt open — no error flash.
        return RedirectResponse(url=_identity_prompt_url(slug, "expired"), status_code=303)
    return _identity_error_response(
        request,
        settings=settings,
        message=message,
        json_payload={"error": "password_required", "message": message},
        json_status=400,
    )


def _identity_auth_failure(
    exc: ImpersonationError,
    *,
    request: Request,
    settings: Settings,
    db: Session,
    slug: str,
    cache: _IdentityCacheCtx,
) -> Response:
    """Upstream refused the password: never keep it, re-prompt when it was cached."""
    if cache.enabled:
        identity_cache.forget(db, cookie=cache.cookie, app_id=cache.app.id)
    payload, status = _impersonation_error_payload(exc)
    if cache.from_cache and not _wants_json(request):
        # Most likely an AD password change since it was cached.
        return RedirectResponse(url=_identity_prompt_url(slug, "rejected"), status_code=303)
    return _identity_error_response(
        request,
        settings=settings,
        message=payload.get("message") or str(exc),
        json_payload=payload,
        json_status=status,
    )


def _identity_cache_after_success(
    response: Response,
    *,
    db: Session,
    settings: Settings,
    cache: _IdentityCacheCtx,
    remember: bool,
    password: str,
) -> None:
    """Store, keep or drop the session cache once the upstream accepted the password.

    Best-effort: a cache failure must never break an otherwise successful open.
    """
    if not cache.enabled or cache.from_cache:
        return
    try:
        if not remember:
            identity_cache.forget(db, cookie=cache.cookie, app_id=cache.app.id)
            return
        cookie = identity_cache.remember_password(
            db,
            settings,
            cookie=cache.cookie,
            app=cache.app,
            user_key=cache.user_key,
            user_email=cache.user_email,
            login_username=cache.login_username,
            password=password,
        )
    except Exception:
        db.rollback()
        logger.exception("identity password cache: store failed slug=%s", cache.app.slug)
        return
    identity_cache.set_cache_cookie(response, cookie)


def _open_identity_rbac_denied(
    db,
    slug: str,
    user: UserContext,
    *,
    request: Request,
    settings: Settings,
    wants_json: bool,
):
    denied = _check_app_rbac(db, slug, user, request=request, settings=settings)
    if denied is None:
        return None
    if wants_json:
        return denied
    detail = "Accès refusé à cette application."
    try:
        if denied.body:
            detail = json.loads(denied.body).get("detail") or detail
    except Exception:
        pass
    return _identity_error_redirect(settings=settings, message=str(detail))


def _open_identity_rate_blocked(
    db,
    slug: str,
    user: UserContext,
    *,
    user_key: str,
    request: Request,
    settings: Settings,
    wants_json: bool,
):
    wait = check_identity_attempt_block(slug, user_key)
    if not wait:
        return None
    log_action(
        db,
        actor=user.email or user.username,
        action="robotic.impersonate.blocked_identity",
        target=f"app:{slug}",
        details={
            "app_slug": slug,
            "success": False,
            "reason": "too_many_failed_identity_attempts",
            "credential_mode": "identite_utilisateur",
        },
        ip_address=_client_ip(request),
    )
    message = "Trop de tentatives échouées. Réessayez dans quelques minutes."
    if wants_json:
        return JSONResponse(
            {
                "error": "too_many_attempts",
                "message": message,
                "retry_after": int(wait) + 1,
            },
            status_code=429,
            headers={"Retry-After": str(int(wait) + 1)},
        )
    return _identity_error_redirect(settings=settings, message=message)


@router.get("/internal/basic-auth-header/{slug}")
async def basic_auth_header(
    slug: str,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    """
    Nginx auth_request handler — returns X-Robotic-Authorization header only.

    Never called directly by browsers; consumed internally by Nginx.
    """
    throttle_key = f"basic_auth_header:{slug}:{user.email or user.username}"
    if wait := throttle_retry_after_key(throttle_key, min_interval_seconds=5):
        return Response(status_code=429, headers={"Retry-After": str(int(wait) + 1)})

    denied = _check_app_rbac(db, slug, user, request=request, settings=settings)
    if denied is not None:
        return Response(status_code=denied.status_code)

    try:
        result = await get_basic_auth_header(
            db,
            slug,
            settings,
            actor=user.email or user.username,
            ip_address=_client_ip(request),
            keycloak_user_id=user.keycloak_user_id,
            group_names=user.groups,
            realm_slug=user.realm_slug,
        )
    except ImpersonationCredentialRequiredError:
        return Response(status_code=409)
    except ImpersonationGroupCredentialExcludedError:
        return Response(status_code=409)
    except ImpersonationError:
        return Response(status_code=403)

    return Response(
        status_code=200,
        headers={"X-Robotic-Authorization": result.auth_header},
    )


@router.get("/internal/wsse-header/{slug}")
async def wsse_header(
    slug: str,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    """
    Nginx auth_request handler — returns a fresh X-Wsse-Authorization header.

    Never called directly by browsers; consumed internally by Nginx.
    On throttle: 429 with no header (never reuse a previously generated nonce).
    """
    throttle_key = f"wsse_header:{slug}:{user.email or user.username}"
    if wait := throttle_retry_after_key(throttle_key, min_interval_seconds=5):
        # Refuse rather than serve a cached/reused UsernameToken (replay risk).
        return Response(status_code=429, headers={"Retry-After": str(int(wait) + 1)})

    denied = _check_app_rbac(db, slug, user, request=request, settings=settings)
    if denied is not None:
        return Response(status_code=denied.status_code)

    try:
        result = await get_wsse_header(
            db,
            slug,
            settings,
            actor=user.email or user.username,
            ip_address=_client_ip(request),
            keycloak_user_id=user.keycloak_user_id,
            group_names=user.groups,
            realm_slug=user.realm_slug,
        )
    except ImpersonationCredentialRequiredError:
        return Response(status_code=409)
    except ImpersonationGroupCredentialExcludedError:
        return Response(status_code=409)
    except ImpersonationError:
        return Response(status_code=403)

    return Response(
        status_code=200,
        headers={"X-Wsse-Authorization": result.wsse_header},
    )
