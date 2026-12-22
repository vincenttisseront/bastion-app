"""FastAPI entrypoint — SSO portal + Bastion Pro UI."""

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.admin.acme import router as admin_acme_router
from app.admin.domains import router as admin_domains_router
from app.admin.ip_groups import router as admin_ip_groups_router
from app.admin.mfa import router as admin_mfa_router
from app.admin.mtls import router as admin_mtls_router
from app.admin.passkeys import router as admin_passkeys_router
from app.admin.activesync_devices import router as admin_activesync_devices_router
from app.admin.files import router as admin_files_router
from app.admin.infrastructure import router as infrastructure_router
from app.admin.rbac_access import router as admin_rbac_access_router
from app.admin.rbac_accounts import router as admin_rbac_accounts_router
from app.admin.rbac_governance import router as admin_rbac_governance_router
from app.admin.rbac_groups import router as admin_rbac_groups_router
from app.admin.realms import router as admin_realms_router
from app.admin.user_sessions import router as admin_user_sessions_router
from app.admin.reporting import router as admin_reporting_router
from app.admin.waf import router as admin_waf_router
from app.api_errors import api_error_from_detail, api_error_response, public_validation_errors
from app.auth.auth_request import router as auth_router
from app.bastion.unknown_host_routes import router as unknown_host_router
from app.auth.breakglass import admin_router as breakglass_admin_router
from app.auth.breakglass import router as breakglass_router
from app.auth.breakglass_cookie_middleware import BreakglassCookieRotationMiddleware
from app.database import engine
from app.files.routes import router as files_browser_router
from app.health_scheduler import start_health_scheduler, stop_health_scheduler
from app.logging_config import configure_logging
from app.logging_middleware import RequestIdMiddleware
from app.models import Base
from app.auth.oidc_bff import router as oidc_bff_router
from app.auth.passkey_login import router as passkey_login_router
from app.auth.passkey_profile import router as passkey_profile_router
from app.realm_service import router as realm_router
from app.robotic.client_open_action import router as robotic_router
from app.robotic.session_cookie_hop import router as session_cookie_hop_router
from app.services import authenticated_router as apps_read_router
from app.services import router as apps_router
from app.sso_settings import get_settings
from app.subdomain.activesync_auth import router as activesync_router
from app.subdomain.subdomain_auth import router as subdomain_router
from app.vault.routes import router as vault_router
from app.web.admin_branding import router as admin_branding_router
from app.web.admin_tickets import router as admin_tickets_router
from app.web.admin_assistant import router as admin_assistant_router
from app.web.companion import router as companion_router
from app.web.admin_configuration import router as admin_configuration_router
from app.web.admin_siem_ca import router as admin_siem_ca_router
from app.web.admin_dependencies import router as admin_dependencies_router
from app.web.admin_infrastructure import router as admin_infrastructure_router
from app.web.admin_logs import router as admin_logs_router
from app.web.admin_setup_wizard import router as admin_setup_wizard_router
from app.web.audit_service import router as audit_router
from app.web.constants import APP_VERSION
from app.web.csrf import CrossOriginWriteMiddleware, CsrfCookieMiddleware, portal_signing_secret
from app.web.flash import base_template_context, flash_redirect
from app.web.global_search import router as global_search_router
from app.web.health_service import router as health_router
from app.web.metrics_service import router as metrics_router
from app.web.notifications_routes import router as admin_notifications_router
from app.web.pages import admin_router as pages_admin_router
from app.web.pages import authenticated_router as pages_user_router
from app.web.pages import router as pages_router
from app.web.portal import router as portal_router
from app.web.slack_events import router as slack_events_router
from app.web.tickets_portal import router as tickets_portal_router
from app.web.sessions_service import admin_router as sessions_admin_router
from app.web.sessions_service import router as sessions_router
from app.web.templates import render
from app.web.user_context import require_admin
from app.web.openapi_responses import (
    RESP_400,
    RESP_401,
    RESP_403,
    RESP_404,
    RESP_409,
    RESP_422,
    RESP_500,
    RESP_503,
)

_PATH_AUTH_LOGIN = "/auth/login"
_MIME_JS = "application/javascript"
_MSG_NOT_FOUND = "Not found"
_CACHE_PUBLIC_WEEK = "public, max-age=604800"

STATIC_DIR = Path(__file__).resolve().parent / "static"
logger = logging.getLogger("app.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    configure_logging(settings)
    if not settings.is_test:
        # SIGUSR1 → all thread stacks on stderr, even with the GIL frozen
        # (sent by app.healthcheck right before it kills a hung process).
        from app.healthcheck import install_stack_dump_handler

        install_stack_dump_handler()

    Base.metadata.create_all(bind=engine)
    from app.branding import ensure_branding_dir
    from app.database import SessionLocal
    from app.db.hot_store import sync_hot_engine_from_config
    from app.runtime_secrets_service import (
        ensure_portal_runtime_secrets,
        resolve_session_hop_secret,
    )
    from app.vault.encryption_key_store import (
        EncryptionKeyStoreError,
        ensure_encryption_key,
    )
    from app.web.app_logos import ensure_logo_dir

    db = SessionLocal()
    try:
        version = ensure_encryption_key(db, settings)
        logger.info("vault encryption key ready version=%s", version)
        # HMAC hop / break-glass: SQLite is source of truth (migrate seeds them).
        # Env SESSION_HOP_SECRET / BREAKGLASS_JWT_SECRET remain optional overrides.
        # Skip ensure under pytest (PORTAL_ENVIRONMENT=test) — TestClient uses a
        # separate DB engine than SessionLocal; hop secret comes from conftest env.
        if not settings.is_test:
            ensure_portal_runtime_secrets(db, settings, actor="lifespan")
            hop = resolve_session_hop_secret(settings, db=db)
            if not hop:
                raise RuntimeError(
                    "SESSION_HOP_SECRET missing after ensure "
                    "(set env override or check portal_settings / migrate)"
                )
            from app.web.csrf import portal_signing_secret

            # S7: fail closed in production if no dedicated signing secret.
            portal_signing_secret(settings)
            from app.security.banning.engine import ensure_security_defaults

            ensure_security_defaults(db)
            try:
                from app.bastion.nginx_subdomain_export import (
                    write_subdomain_apps_exports,
                )

                write_subdomain_apps_exports(db, settings)
            except Exception:
                logger.exception(
                    "subdomain nginx export at startup failed (non-fatal)"
                )
            try:
                from app.acme.mtls_ca import (
                    ensure_self_managed_ca,
                    write_mtls_nginx_export,
                )

                ensure_self_managed_ca(settings)
                write_mtls_nginx_export(settings)
            except Exception:
                logger.exception(
                    "mTLS self-managed CA init at startup failed (non-fatal)"
                )
        try:
            sync_hot_engine_from_config(db, settings)
        except Exception:
            logger.exception("hot store: failed to sync engine at startup (non-fatal)")
        if (
            not settings.is_production
            and not settings.is_test
            and not (settings.breakglass_jwt_secret or "").strip()
        ):
            logger.warning(
                "BREAKGLASS_JWT_SECRET unset — using SQLite/UI secret or legacy "
                "VAULT_PORTAL_INTERNAL_TOKEN fallback; prefer a dedicated secret"
            )
    except EncryptionKeyStoreError:
        logger.exception("vault encryption key store failed — refusing to start")
        raise
    finally:
        db.close()

    ensure_logo_dir(settings)
    ensure_branding_dir(settings)
    start_health_scheduler(settings)
    from app.siem.worker import start_siem_scheduler, stop_siem_scheduler

    start_siem_scheduler(settings)
    app.state.oauth2_proxy_http = httpx.AsyncClient(timeout=5.0)
    try:
        yield
    finally:
        await app.state.oauth2_proxy_http.aclose()
        stop_siem_scheduler()
        stop_health_scheduler()


app = FastAPI(
    title="bastion-app — SSO Portal",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(RequestIdMiddleware)
app.add_middleware(BreakglassCookieRotationMiddleware)

from app.i18n.middleware import LocaleMiddleware  # noqa: E402
from app.security.banning.middleware import SecurityBanMiddleware  # noqa: E402

app.add_middleware(SecurityBanMiddleware)
app.add_middleware(LocaleMiddleware)
app.add_middleware(CsrfCookieMiddleware)
app.add_middleware(CrossOriginWriteMiddleware)

# Neutral public aliases — registered before the /static mount.
_PORTAL_STATIC_ALIASES = {
    "/static/portal.css": ("css/bastion.css", "text/css"),
    "/static/portal-theme.js": ("js/bastion-theme.js", _MIME_JS),
    "/static/portal-busy.js": ("js/bastion-busy.js", _MIME_JS),
    "/static/portal-modal.js": ("js/bastion-modal.js", _MIME_JS),
    "/static/portal-login.js": ("js/bastion-login.js", _MIME_JS),
}


def _register_portal_static_aliases(application: FastAPI) -> None:
    root = STATIC_DIR.resolve()

    def _make_handler(rel: str, media: str):
        async def _serve():
            path = (STATIC_DIR / rel).resolve()
            if not str(path).startswith(str(root)) or not path.is_file():
                raise HTTPException(status_code=404, detail=_MSG_NOT_FOUND)
            return FileResponse(
                path,
                media_type=media,
                headers={"Cache-Control": _CACHE_PUBLIC_WEEK},
            )

        return _serve

    for url_path, (rel, media) in _PORTAL_STATIC_ALIASES.items():
        application.add_api_route(
            url_path,
            _make_handler(rel, media),
            methods=["GET"],
            include_in_schema=False,
        )


_register_portal_static_aliases(app)

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/media/app-logos/{filename}", responses=RESP_404)
async def serve_app_logo(filename: str):
    """Serve catalogue logos from PORTAL_DATA_DIR (not package static/)."""
    from app.web.app_logos import (
        logo_filename,
        media_type_for_filename,
        resolve_logo_file,
    )

    safe = logo_filename(filename)
    if safe is None or safe != filename:
        raise HTTPException(status_code=404, detail=_MSG_NOT_FOUND)
    path = resolve_logo_file(safe)
    if path is None:
        raise HTTPException(status_code=404, detail=_MSG_NOT_FOUND)
    return FileResponse(
        path,
        media_type=media_type_for_filename(safe),
        headers={"Cache-Control": _CACHE_PUBLIC_WEEK},
    )


@app.get("/media/branding/{filename}", responses=RESP_404)
async def serve_branding_asset(filename: str):
    """Serve branding logo/favicon from PORTAL_DATA_DIR."""
    from app.branding import media_type_for_branding_filename, resolve_branding_file

    path = resolve_branding_file(filename)
    if path is None:
        raise HTTPException(status_code=404, detail=_MSG_NOT_FOUND)
    return FileResponse(
        path,
        media_type=media_type_for_branding_filename(filename),
        headers={"Cache-Control": _CACHE_PUBLIC_WEEK},
    )


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "phase": "5"}


def _admin_logs_api_path(path: str) -> bool:
    """JSON/SSE under /admin/logs — never HTML-redirect on 403."""
    return (
        path == "/admin/logs/stream"
        or path.startswith("/admin/logs/containers/")
        or path.startswith("/admin/logs/apps/")
    )


def _json_api_path(path: str) -> bool:
    """REST/SSE/JSON-only paths — keep machine-readable errors."""
    if path.startswith("/api/"):
        return True
    if _admin_logs_api_path(path):
        return True
    if path in (_PATH_AUTH_LOGIN, "/auth/logout"):
        return True
    return False


def _wants_json_response(request: Request) -> bool:
    accept = (request.headers.get("accept") or "").lower()
    if request.headers.get("x-requested-with") == "XMLHttpRequest":
        return True
    if "application/json" not in accept:
        return False
    # Prefer HTML when the client explicitly accepts both (typical fetch wrappers).
    return "text/html" not in accept


def _exception_detail_message(detail: Any, locale: str = "fr") -> str:
    from app.i18n.catalog import t as translate

    if isinstance(detail, str):
        return translate(detail, locale)
    if isinstance(detail, list):
        return translate(
            "Données invalides — vérifiez les paramètres de la requête.", locale
        )
    if isinstance(detail, dict):
        raw = str(detail.get("message") or detail.get("_form") or "Requête invalide.")
        return translate(raw, locale)
    return translate("Requête invalide.", locale)

def _html_error_fallback(path: str, request: Request, settings) -> str:
    if path.startswith("/admin/"):
        return "/admin"
    from app.web.user_context import get_user_context

    if get_user_context(request, settings) is not None:
        return "/apps"
    return _PATH_AUTH_LOGIN


def _html_client_error_response(
    request: Request,
    *,
    status_code: int,
    message: str,
):
    settings = get_settings()
    path = request.url.path
    if path.startswith("/admin/"):
        response = RedirectResponse(
            url=_html_error_fallback(path, request, settings),
            status_code=302,
        )
        flash_redirect(
            response,
            message,
            "warning",
            portal_signing_secret(settings),
        )
        return response
    ctx = base_template_context(request, settings, APP_VERSION, hide_chrome=True)
    return render(
        "errors/400.html",
        **ctx,
        error_message=message,
        # Shown on the page: 405 / 413 / 422 … must not read "400".
        error_code=status_code,
        status_code=status_code,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    from app.i18n.middleware import get_request_locale

    path = request.url.path
    locale = get_request_locale(request)
    if _json_api_path(path) or _wants_json_response(request):
        return api_error_from_detail(
            status_code=422, detail=public_validation_errors(exc.errors()), locale=locale
        )
    return _html_client_error_response(
        request,
        status_code=422,
        message=_exception_detail_message(exc.errors(), locale),
    )


from app.auth.mfa_gate import (  # noqa: E402
    MfaChallengeRequired,
    MfaEnrollmentRequired,
)


@app.exception_handler(MfaChallengeRequired)
async def mfa_challenge_required_handler(request: Request, exc: MfaChallengeRequired):
    from fastapi.responses import JSONResponse, RedirectResponse

    if _wants_json_response(request) or _json_api_path(request.url.path):
        return JSONResponse(
            {"detail": "mfa_required", "challenge_url": exc.redirect_url},
            status_code=401,
        )
    return RedirectResponse(url=exc.redirect_url, status_code=303)


@app.exception_handler(MfaEnrollmentRequired)
async def mfa_enrollment_required_handler(
    request: Request, exc: MfaEnrollmentRequired
):
    from fastapi.responses import JSONResponse, RedirectResponse

    if _wants_json_response(request) or _json_api_path(request.url.path):
        return JSONResponse(
            {"detail": "mfa_enrollment_required", "enroll_url": exc.redirect_url},
            status_code=401,
        )
    return RedirectResponse(url=exc.redirect_url, status_code=303)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    from app.i18n.middleware import get_request_locale

    path = request.url.path
    locale = get_request_locale(request)
    # Native OIDC BFF + REST APIs: return JSON (do not HTML-redirect /auth/login → itself).
    headers = dict(exc.headers) if exc.headers else None
    if _json_api_path(path):
        return api_error_from_detail(
            status_code=exc.status_code,
            detail=exc.detail,
            headers=headers,
            locale=locale,
        )
    wants_json = _wants_json_response(request)
    if exc.status_code in (401, 429, 503) or (
        wants_json and exc.status_code not in (403, 404)
    ):
        handled = _http_exc_simple_status(
            request, exc, wants_json=wants_json, headers=headers, locale=locale
        )
        if handled is not None:
            return handled
    return _http_exc_remaining(
        request, exc, wants_json=wants_json, headers=headers, locale=locale
    )


def _http_exc_remaining(
    request: Request,
    exc: StarletteHTTPException,
    *,
    wants_json: bool,
    headers,
    locale: str,
):
    if exc.status_code == 403:
        return _http_exc_forbidden(request, exc, wants_json=wants_json, headers=headers, locale=locale)
    if exc.status_code == 404:
        settings = get_settings()
        ctx = base_template_context(request, settings, APP_VERSION, hide_chrome=True)
        return render("errors/404.html", **ctx, status_code=404)
    if wants_json:
        return api_error_from_detail(
            status_code=exc.status_code,
            detail=exc.detail,
            headers=headers,
            locale=locale,
        )
    return _html_client_error_response(
        request,
        status_code=exc.status_code,
        message=_exception_detail_message(exc.detail, locale),
    )


def _http_exc_simple_status(
    request: Request,
    exc: StarletteHTTPException,
    *,
    wants_json: bool,
    headers,
    locale: str,
):
    if exc.status_code == 401:
        if wants_json:
            return api_error_from_detail(
                status_code=401,
                detail=exc.detail,
                headers=headers,
                locale=locale,
            )
        return RedirectResponse(url=_PATH_AUTH_LOGIN, status_code=302)
    if exc.status_code in (429, 503):
        if wants_json:
            return api_error_from_detail(
                status_code=exc.status_code,
                detail=exc.detail,
                headers=headers,
                locale=locale,
            )
        settings = get_settings()
        ctx = base_template_context(request, settings, APP_VERSION, hide_chrome=True)
        return render(f"errors/{exc.status_code}.html", **ctx, status_code=exc.status_code)
    return None


def _http_exc_forbidden(
    request: Request,
    exc: StarletteHTTPException,
    *,
    wants_json: bool,
    headers,
    locale: str,
):
    if wants_json:
        return api_error_from_detail(
            status_code=403,
            detail=exc.detail,
            headers=headers,
            locale=locale,
        )
    # Authenticated end-users hitting /dashboard or /admin → home launcher
    from app.web.user_context import get_user_context

    settings = get_settings()
    if get_user_context(request, settings) is not None:
        return RedirectResponse(url="/apps", status_code=302)
    ctx = base_template_context(request, settings, APP_VERSION, hide_chrome=True)
    return render("errors/403.html", **ctx, status_code=403)


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    from app.i18n.catalog import t as translate
    from app.i18n.middleware import get_request_locale

    logger.exception("unhandled error path=%s", request.url.path)
    if request.url.path.startswith("/api/"):
        raise exc
    accept = (request.headers.get("accept") or "").lower()
    locale = get_request_locale(request)
    if "application/json" in accept:
        return api_error_response(
            status_code=500,
            message=translate(
                "Erreur interne — l’incident a été journalisé.", locale
            ),
        )
    settings = get_settings()
    ctx = base_template_context(request, settings, APP_VERSION, hide_chrome=True)
    return render("errors/500.html", **ctx, status_code=500)


from app.i18n.routes import router as locale_router  # noqa: E402

app.include_router(locale_router)
app.include_router(pages_router)
app.include_router(pages_user_router)
app.include_router(pages_admin_router)
app.include_router(unknown_host_router)
app.include_router(portal_router)
app.include_router(tickets_portal_router)
app.include_router(files_browser_router)
app.include_router(global_search_router)
app.include_router(health_router)
app.include_router(admin_realms_router)
app.include_router(admin_acme_router)
app.include_router(admin_domains_router)
app.include_router(admin_ip_groups_router)
app.include_router(admin_mfa_router)
app.include_router(admin_mtls_router)
app.include_router(admin_passkeys_router)
app.include_router(admin_waf_router)
app.include_router(admin_reporting_router)
app.include_router(infrastructure_router)
app.include_router(admin_rbac_groups_router)
# Before rbac_access: /admin/rbac/users/new must win over /admin/rbac/users/{keycloak_user_id}.
app.include_router(admin_rbac_accounts_router)
app.include_router(admin_rbac_access_router)
app.include_router(admin_activesync_devices_router)
app.include_router(admin_rbac_governance_router)
app.include_router(admin_files_router)
app.include_router(admin_user_sessions_router)
app.include_router(admin_logs_router)
app.include_router(admin_notifications_router)
app.include_router(admin_dependencies_router)
app.include_router(admin_branding_router)
app.include_router(admin_tickets_router)
app.include_router(slack_events_router)
app.include_router(admin_configuration_router)
app.include_router(admin_assistant_router)
app.include_router(companion_router)
app.include_router(admin_siem_ca_router)
app.include_router(admin_setup_wizard_router)
app.include_router(admin_infrastructure_router)
app.include_router(audit_router)
app.include_router(metrics_router)
app.include_router(sessions_router)
app.include_router(sessions_admin_router)
app.include_router(auth_router)
app.include_router(oidc_bff_router)
app.include_router(passkey_login_router)
app.include_router(passkey_profile_router)
app.include_router(breakglass_router)
# Admin break-glass session APIs — guard attached here to avoid circular import
# with user_context (which imports breakglass for cookie validation).
app.include_router(breakglass_admin_router, dependencies=[Depends(require_admin)])
app.include_router(apps_read_router)
app.include_router(apps_router)
app.include_router(realm_router)
app.include_router(subdomain_router)
app.include_router(activesync_router)
app.include_router(vault_router)
app.include_router(robotic_router)
app.include_router(session_cookie_hop_router)
