"""Generate front-nginx server blocks for subdomain_proxy apps from App DB.

Target architecture: Traefik/edge terminates TLS → bastion-nginx:8080 (Host-based)
→ upstream app. Session cookie hop is always included (product-agnostic).
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app import re_safe
from app.access_modes import normalize_access_mode
from app.bastion.bastion_fields import normalize_sso_bridge
from app.bastion.m2m_policy import bypass_paths_for_app
from app.bastion.nginx_error_pages import error_page_lines, server_error_pages_lines
from app.bastion.redirect_fqdns import active_redirect_fqdns, generate_redirect_server_block
from app.bastion.upstream_proxy import upstream_origin
from app.bastion.upstream_tls import (
    nginx_proxy_ssl_verify_directive,
    resolve_upstream_tls_verify,
)
from app.ip_access import nginx_ip_filter_lines
from app.models import App
from app.sso_settings import Settings

_SAFE_SLUG = re_safe.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

# Indented nginx snippet lines reused across location blocks (Sonar S1192).
_NGX_PROXY_HOST = "        proxy_set_header Host $host;"
_NGX_PROXY_AUTHORIZATION = "        proxy_set_header Authorization $http_authorization;"
_NGX_PROXY_PASS_REQUEST_HEADERS = "        proxy_pass_request_headers on;"
_NGX_PROXY_X_AUTH_USER = "        proxy_set_header X-Auth-User $auth_user;"
_NGX_PROXY_X_AUTH_APP = "        proxy_set_header X-Auth-App $auth_app;"
_NGX_PROXY_X_AUTH_SOURCE = "        proxy_set_header X-Auth-Source $auth_source;"
# Canonical backend identity for HTTP REMOTE_USER apps (Zabbix, …) — SSO email.
_NGX_PROXY_X_REMOTE_USER = "        proxy_set_header X-Remote-User $bastion_remote_user;"
_NGX_MODSECURITY_OFF = "        modsecurity off;"
# CrushFTP named-upstream CRS exclusions. Connector + SecRuleEngine come from the
# subdomain family (server{} snippet) — never forced here (see below).
_CRUSHFTP_CRS_JS_LFI = (
    '        SecRule REQUEST_URI "@rx ^/WebInterface/Resources/[^?]*\\.js$" '
    '"id:1500101,phase:1,pass,nolog,ctl:ruleRemoveById=930130"'
)
_CRUSHFTP_CRS_UPLOAD_BODY = (
    '        SecRule REQUEST_HEADERS:Content-Type '
    '"@rx ^(?:multipart/form-data|application/octet-stream)" '
    '"id:1500103,phase:1,pass,nolog,ctl:requestBodyAccess=Off"'
)
_NGX_AUTH_REQUEST_OFF = "        auth_request off;"
_NGX_PROXY_PASS_UPSTREAM = "        proxy_pass $app_upstream;"
_NGX_PROXY_HTTP_VERSION = "        proxy_http_version 1.1;"
_NGX_PROXY_BUFFERING_OFF = "        proxy_buffering off;"
_NGX_PROXY_REQUEST_BUFFERING_OFF = "        proxy_request_buffering off;"
_NGX_PROXY_CONNECT_TIMEOUT_60 = "        proxy_connect_timeout 60s;"
_NGX_PROXY_X_FORWARDED_PROTO = "        proxy_set_header X-Forwarded-Proto $bastion_forwarded_proto;"
_NGX_PROXY_X_REAL_IP = "        proxy_set_header X-Real-IP $remote_addr;"
_NGX_PROXY_X_FORWARDED_FOR = "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"
_NGX_PROXY_COOKIE = "        proxy_set_header Cookie $http_cookie;"
# S4: application upstreams never receive portal session tokens (see
# nginx-subdomain-auth.map.conf). Only /.bastion/* → portal keeps $http_cookie.
_NGX_PROXY_APP_COOKIE = "        proxy_set_header Cookie $bastion_upstream_app_cookie;"
# S2: the EAS path is reachable with any forged Basic header — throttle per IP
# (zone in nginx-portal-rate-limits.conf / WAF export).
_NGX_LIMIT_REQ_ACTIVESYNC = "        limit_req zone=activesync_auth burst=100 nodelay;"
_NGX_AUTH_SET_USER = "        auth_request_set $auth_user $upstream_http_x_auth_user;"
_NGX_AUTH_SET_APP = "        auth_request_set $auth_app $upstream_http_x_auth_app;"
_NGX_AUTH_SET_SOURCE = "        auth_request_set $auth_source $upstream_http_x_auth_source;"
_NGX_PROXY_REDIRECT_OFF = "        proxy_redirect off;"
# fetch()/XHR 401 body — same shape as app/api_errors.py. No single quote (it
# sits in a single-quoted nginx string) and no "$" (nginx variable).
_UNAUTH_FETCH_BODY = (
    '{"code":"unauthorized","message":"Authentification requise : '
    'reconnectez-vous sur le portail."}'
)
_NGX_RETURN_CRUSH_UI = "        return 302 /WebInterface/new-ui/index.html;"


def iter_subdomain_proxy_apps(db: Session) -> list[App]:
    """Enabled apps with subdomain_proxy + public_fqdn (ordered by slug)."""
    apps = db.query(App).filter_by(enabled=True).order_by(App.slug).all()
    out: list[App] = []
    for app in apps:
        if normalize_access_mode(app.access_mode) != "subdomain_proxy":
            continue
        if not (app.public_fqdn or "").strip():
            continue
        out.append(app)
    return out


def _upstream_host(upstream_url: str) -> str:
    host = urlparse((upstream_url or "").strip()).hostname
    return host or "127.0.0.1"


def _nginx_escape(value: str) -> str:
    """Minimal escaping for nginx string contexts (quotes / backslash)."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def subdomain_app_inventory_entry(app: App, settings: Settings) -> dict[str, Any]:
    fqdn = (app.public_fqdn or "").strip()
    realm = (app.realm_slug or "").strip() or settings.sso_portal_default_realm_slug
    return {
        "slug": app.slug,
        "label": app.label,
        "public_fqdn": fqdn,
        "redirect_fqdns": active_redirect_fqdns(app),
        "upstream_url": (app.upstream_url or "").rstrip("/") + "/",
        "upstream_host": _upstream_host(app.upstream_url or ""),
        "realm_slug": realm,
        "access_mode": "subdomain_proxy",
        "session_cookie_hop": True,
        "hop_path": "/.bastion/session-cookies",
        "allow_activesync": bool(getattr(app, "allow_activesync", False)),
        "m2m_accept_basic": bool(getattr(app, "m2m_accept_basic", False)),
        "m2m_accept_bearer": bool(getattr(app, "m2m_accept_bearer", False)),
        "m2m_bypass_paths": bypass_paths_for_app(app),
        "m2m_bypass_long_timeout": bool(getattr(app, "m2m_bypass_long_timeout", False)),
    }


# auth_request_set — surface FastAPI X-Auth-Error in access logs (no-session,
# no-app-for-host, native-session-rejected). Host = literal $bastion_vhost_fqdn;
# Cookie = $bastion_auth_cookie rebuilt from $bastion_pass_* in location /.
_AUTH_REQUEST_DIAG_LINES = (
    "        auth_request_set $bastion_auth_err $upstream_http_x_auth_error;",
    "        auth_request_set $bastion_auth_app $upstream_http_x_auth_app;",
)

# Capture client Cookie in location / BEFORE auth_request.
# Do not also set these at server{} — rewrite on auth would wipe them.
# Snapshot from $cookie_bastion_session + $http_cookie. Keep auth_request,
# error_page 401 and proxy in the same location / (no if{}, no circular maps).
_AUTH_COOKIE_CAPTURE_LINES = (
    "        # Snapshot from cookie module — no if{} / map cycle / 418 gate.",
    "        set $bastion_pass_session $cookie_bastion_session;",
    "        set $bastion_pass_cookie $http_cookie;",
    '        set $bastion_auth_cookie '
    '"bastion_session=$bastion_pass_session; $bastion_pass_cookie";',
)


# Mobile / M2M clients never get HTML; 401 keeps its WWW-Authenticate handler.
_EAS_ERROR_PAGE_LINES = error_page_lines("txt", indent="        ", exclude=(401,))
_M2M_ERROR_PAGE_LINES = error_page_lines("txt", indent="        ")
# Browser locations that map 401/403/503 to the portal redirect.
_GATED_ERROR_PAGE_LINES = error_page_lines("html", indent="        ", exclude=(401, 403, 503))


def _activesync_locations(
    slug: str,
    *,
    upstream_is_https: bool = False,
    upstream_tls_verify: bool = False,
) -> list[str]:
    """Locations that skip browser SSO redirect; require Basic or SSO via activesync-auth.

    EAS uses long-lived Ping (often 15–30 min) and large Sync bodies — buffering off,
    high body limit, and no WebSocket Connection rewrite (would break keep-alive Ping).
    CRS is off on these locations only: WBXML POST bodies trip SQLi/XSS rules.
    Subdomain WAF stays armed for other paths.
    """
    ssl_lines: list[str] = []
    if upstream_is_https:
        ssl_lines = [
            "        proxy_ssl_server_name on;",
            nginx_proxy_ssl_verify_directive(upstream_tls_verify),
        ]
    return [
        "    # Mobile ActiveSync / Autodiscover (allow_activesync=true)",
        "    # Ping heartbeat needs read timeout >> default 60s (iOS often 900–1800s).",
        "    location ~* ^/Microsoft-Server-ActiveSync {",
        "        # WBXML Sync/Ping — CRS false positives; subdomain WAF stays on elsewhere.",
        _NGX_MODSECURITY_OFF,
        *_AUTH_COOKIE_CAPTURE_LINES,
        _NGX_LIMIT_REQ_ACTIVESYNC,
        "        auth_request /internal/activesync-auth;",
        *_AUTH_REQUEST_DIAG_LINES,
        f"        error_page 401 = @activesync_unauthorized_{slug};",
        # 429 (S2 limit), 500 (auth backend down), 502/504 (upstream): text/plain.
        *_EAS_ERROR_PAGE_LINES,
        "",
        "        client_max_body_size 64m;",
        _NGX_PROXY_PASS_UPSTREAM,
        _NGX_PROXY_REDIRECT_OFF,
        _NGX_PROXY_HTTP_VERSION,
        _NGX_PROXY_BUFFERING_OFF,
        _NGX_PROXY_REQUEST_BUFFERING_OFF,
        "        proxy_read_timeout 3600s;",
        "        proxy_send_timeout 3600s;",
        _NGX_PROXY_CONNECT_TIMEOUT_60,
        *ssl_lines,
        _NGX_PROXY_HOST,
        _NGX_PROXY_X_REAL_IP,
        _NGX_PROXY_X_FORWARDED_FOR,
        _NGX_PROXY_X_FORWARDED_PROTO,
        "        # Upstream (grommunio) validates Basic; auth_request only gates access.",
        _NGX_PROXY_AUTHORIZATION,
        _NGX_PROXY_APP_COOKIE,
        _NGX_PROXY_PASS_REQUEST_HEADERS,
        "",
        _NGX_AUTH_SET_USER,
        _NGX_AUTH_SET_APP,
        _NGX_AUTH_SET_SOURCE,
        _NGX_PROXY_X_AUTH_USER,
        _NGX_PROXY_X_AUTH_APP,
        _NGX_PROXY_X_AUTH_SOURCE,
        "    }",
        "",
        "    location ~* ^/(AutoDiscover|autodiscover)/ {",
        _NGX_MODSECURITY_OFF,
        *_AUTH_COOKIE_CAPTURE_LINES,
        _NGX_LIMIT_REQ_ACTIVESYNC,
        "        auth_request /internal/activesync-auth;",
        *_AUTH_REQUEST_DIAG_LINES,
        f"        error_page 401 = @activesync_unauthorized_{slug};",
        # 429 (S2 limit), 500 (auth backend down), 502/504 (upstream): text/plain.
        *_EAS_ERROR_PAGE_LINES,
        "",
        "        client_max_body_size 1m;",
        _NGX_PROXY_PASS_UPSTREAM,
        _NGX_PROXY_REDIRECT_OFF,
        _NGX_PROXY_HTTP_VERSION,
        _NGX_PROXY_BUFFERING_OFF,
        _NGX_PROXY_REQUEST_BUFFERING_OFF,
        "        proxy_read_timeout 120s;",
        "        proxy_send_timeout 120s;",
        *ssl_lines,
        _NGX_PROXY_HOST,
        _NGX_PROXY_X_REAL_IP,
        _NGX_PROXY_X_FORWARDED_FOR,
        _NGX_PROXY_X_FORWARDED_PROTO,
        _NGX_PROXY_AUTHORIZATION,
        _NGX_PROXY_APP_COOKIE,
        "",
        _NGX_AUTH_SET_USER,
        _NGX_AUTH_SET_APP,
        _NGX_AUTH_SET_SOURCE,
        _NGX_PROXY_X_AUTH_USER,
        _NGX_PROXY_X_AUTH_APP,
        _NGX_PROXY_X_AUTH_SOURCE,
        "    }",
        "",
        f"    location @activesync_unauthorized_{slug} {{",
        _NGX_MODSECURITY_OFF,
        '        add_header WWW-Authenticate \'Basic realm="ActiveSync"\' always;',
        "        default_type text/plain;",
        "        return 401 \"ActiveSync authentication required\\n\";",
        "    }",
        "",
    ]


def _crushftp_named_modsecurity_lines() -> list[str]:
    """CRS on the CrushFTP upstream follows the subdomain WAF family.

    No `modsecurity` / `SecRuleEngine` here: the named location inherits the
    connector switch and the engine mode from server{} (snippet
    modsecurity-subdomain.conf), so Admin → WAF governs CrushFTP like any
    subdomain path — Off = no CRS, DetectionOnly = audit log only, On = 403,
    and Désarmer stops it. A location-level `SecRuleEngine` would override the
    family at merge time; `ctl:ruleEngine=On` never runs while the engine is
    Off and turned DetectionOnly into blocking.

    Only CrushFTP false-positive exclusions live here (password*.js = 930130,
    no body inspection on uploads). Command API is a separate location (CRS off).
    """
    return [
        "        # CRS follows the subdomain WAF family (Admin → WAF): connector and",
        "        # engine mode inherited from server{}. CrushFTP FP exclusions only.",
        "        # /WebInterface/function is a dedicated location with CRS off.",
        "        modsecurity_rules '",
        _CRUSHFTP_CRS_JS_LFI,
        _CRUSHFTP_CRS_UPLOAD_BODY,
        "        ';",
    ]


def _crushftp_function_api_locations(
    *,
    slug: str,
    auth_request_set_user_lines: list[str],
    proxy_body_lines: list[str],
) -> list[str]:
    """SSO-gated CrushFTP command API with CRS off (UserManager save = FILE:// + XML).

    ctl:ruleRemoveByTag on @app_upstream runs too late (after CRS phase 1 → 403).
    Cookie filter stays in the named location (must not share auth_request).
    """
    named = f"@app_function_{slug}"
    return [
        "    # CrushFTP command API — CRS off (FILE:// VFS + XML UserManager save).",
        "    # ^~ beats location / so POSTs never inherit @app_upstream CRS.",
        "    location ^~ /WebInterface/function {",
        _NGX_MODSECURITY_OFF,
        *_AUTH_COOKIE_CAPTURE_LINES,
        "        auth_request /internal/subdomain-auth;",
        *_AUTH_REQUEST_DIAG_LINES,
        *auth_request_set_user_lines,
        f"        error_page 401 403 503 = @portal_redirect_{slug};",
        *_GATED_ERROR_PAGE_LINES,
        "        proxy_intercept_errors off;",
        f"        try_files /nonexistent {named};",
        "    }",
        "",
        f"    location {named} {{",
        _NGX_MODSECURITY_OFF,
        "        proxy_intercept_errors off;",
        *proxy_body_lines,
        "    }",
        "",
    ]


def _is_crushftp_app(app: App) -> bool:
    driver = (getattr(app, "robotic_driver", None) or "").strip().lower()
    provision = (getattr(app, "provisioning_driver", None) or "").strip().lower()
    return driver == "crushftp" or provision == "crushftp"


def _m2m_bypass_proxy_lines(
    *,
    ssl_lines: list[str],
    forwarded_ip_lines: list[str],
    cookie_lines: list[str],
    redirect_lines: list[str],
    fqdn_esc: str,
    upstream_host_esc: str,
    long_timeout: bool,
) -> list[str]:
    """Direct upstream proxy — no auth_request, no trusted-header injection."""
    read_timeout = "3600s" if long_timeout else "120s"
    send_timeout = "3600s" if long_timeout else "120s"
    upgrade_lines = (
        [
            "        proxy_set_header Upgrade $http_upgrade;",
            "        proxy_set_header Connection $connection_upgrade;",
        ]
        if long_timeout
        else []
    )
    return [
        _NGX_PROXY_PASS_UPSTREAM,
        *redirect_lines,
        _NGX_PROXY_HTTP_VERSION,
        _NGX_PROXY_BUFFERING_OFF,
        _NGX_PROXY_REQUEST_BUFFERING_OFF,
        "        proxy_buffer_size 128k;",
        "        proxy_buffers 8 128k;",
        "        proxy_busy_buffers_size 256k;",
        *upgrade_lines,
        _NGX_PROXY_CONNECT_TIMEOUT_60,
        f"        proxy_read_timeout {read_timeout};",
        f"        proxy_send_timeout {send_timeout};",
        *ssl_lines,
        _NGX_PROXY_HOST,
        *forwarded_ip_lines,
        _NGX_PROXY_X_FORWARDED_PROTO,
        _NGX_PROXY_AUTHORIZATION,
        *cookie_lines,
        "        proxy_cookie_path / /;",
        f"        proxy_cookie_domain {upstream_host_esc} {fqdn_esc};",
        "",
    ]


# Portal login bounce locations (non-app_oidc). Must not collide with M2M
# ``location = /login`` / ``= /auth/login`` or nginx rejects the conf.
_PORTAL_LOGIN_BOUNCE_PATHS = frozenset({"/login", "/auth/login"})


def _m2m_path_collides_portal_login(path: str) -> bool:
    """True when a bypass path would emit the same exact location as the bounce."""
    base = (path or "").rstrip("/") or "/"
    return base in _PORTAL_LOGIN_BOUNCE_PATHS


def _m2m_bypass_locations(
    app: App,
    *,
    ssl_lines: list[str],
    forwarded_ip_lines: list[str],
    cookie_lines: list[str],
    redirect_lines: list[str],
    fqdn_esc: str,
    upstream_host_esc: str,
) -> list[str]:
    """SSO-bypass locations from App.m2m_bypass_paths (declarative)."""
    from app.bastion.m2m_policy import bypass_paths_for_app, nginx_location_specs

    paths = bypass_paths_for_app(app)
    if not paths:
        return []
    # trusted_headers (etc.) already claim exact /login + /auth/login → portal.
    # Emitting them again as M2M bypass → ``duplicate location "/login"``.
    if normalize_sso_bridge(getattr(app, "sso_bridge", None)) != "app_oidc":
        paths = [p for p in paths if not _m2m_path_collides_portal_login(p)]
    if not paths:
        return []
    long_timeout = bool(getattr(app, "m2m_bypass_long_timeout", False))
    proxy = _m2m_bypass_proxy_lines(
        ssl_lines=ssl_lines,
        forwarded_ip_lines=forwarded_ip_lines,
        cookie_lines=cookie_lines,
        redirect_lines=redirect_lines,
        fqdn_esc=fqdn_esc,
        upstream_host_esc=upstream_host_esc,
        long_timeout=long_timeout,
    )
    blocks: list[str] = [
        "    # M2M path bypass (m2m_bypass_paths) — no portal SSO; upstream auth.",
    ]
    for loc_spec, _kind in nginx_location_specs(paths):
        blocks.extend(
            [
                f"    location {loc_spec} {{",
                _NGX_AUTH_REQUEST_OFF,
                _NGX_MODSECURITY_OFF,
                *_M2M_ERROR_PAGE_LINES,
                *proxy,
                "    }",
                "",
            ]
        )
    return blocks


def _upstream_ssl_proxy_lines(
    *,
    upstream_is_https: bool,
    crushftp: bool,
    tls_verify: bool,
    ssl_name: str | None = None,
) -> list[str]:
    if not upstream_is_https:
        return []
    ssl_lines = [
        "        proxy_ssl_server_name on;",
        nginx_proxy_ssl_verify_directive(tls_verify),
    ]
    if ssl_name:
        # proxy_pass targets an upstream{} name: SNI / certificate check must
        # use the real backend host, not the group name ($proxy_host).
        ssl_lines.insert(1, f"        proxy_ssl_name {ssl_name};")
    if crushftp:
        # CrushFTP often negotiates poorly with default openssl defaults.
        ssl_lines.insert(0, "        proxy_ssl_protocols TLSv1.2 TLSv1.3;")
        ssl_lines.append("        proxy_ssl_session_reuse off;")
    return ssl_lines


# Host / port accepted verbatim in an upstream{} ``server`` line (unquoted).
_UPSTREAM_DNS_HOST = re_safe.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})$")
_UPSTREAM_KEEPALIVE_IDLE_CONNECTIONS = 16


def _upstream_group_name(slug: str) -> str:
    return f"bastion_sub_{slug}"


def _keepalive_upstream_target(origin: str) -> tuple[str, str] | None:
    """(``server`` address, extra params) for an upstream{} — None if unsafe."""
    parsed = urlparse(origin)
    host = (parsed.hostname or "").strip()
    scheme = (parsed.scheme or "").lower()
    if not host or scheme not in ("http", "https"):
        return None
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        address = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
        # Literal IP: nothing to re-resolve.
        return f"{address}:{port}", ""
    if not _UPSTREAM_DNS_HOST.match(host):
        return None
    # DNS name (docker alias, LAN FQDN): runtime resolution like the former
    # `proxy_pass $var` (http{} resolver) — an unresolvable name at reload
    # must not fail nginx -t for every vhost (nginx ≥ 1.27.3 open source).
    return f"{host}:{port}", " resolve"


def _keepalive_upstream_block(
    *, slug: str, origin: str, keepalive_seconds: int
) -> list[str] | None:
    """http{}-level upstream with idle keepalive toward one app origin."""
    target = _keepalive_upstream_target(origin)
    if target is None:
        return None
    address, extra = target
    name = _upstream_group_name(slug)
    return [
        f"# [{slug}] upstream keep-alive — reuse TCP/TLS toward {origin}",
        "# (one handshake per idle socket instead of one per request).",
        f"upstream {name} {{",
        f"    zone {name} 64k;",
        # max_fails=0: a transient error must never mark the only backend down.
        f"    server {address} max_fails=0{extra};",
        f"    keepalive {_UPSTREAM_KEEPALIVE_IDLE_CONNECTIONS};",
        # Below the upstream's own idle timeout: nginx closes first, so it never
        # reuses a socket the backend just dropped (POST would 502, no retry).
        f"    keepalive_timeout {int(keepalive_seconds)}s;",
        "}",
        "",
    ]


def _upstream_cookie_forward_lines(
    *,
    crushftp: bool,
    upstream_host: str,
    upstream_host_esc: str,
    fqdn_esc: str,
) -> tuple[list[str], list[str], list[str]]:
    """Return (cookie_lines, forwarded_ip_lines, redirect_lines)."""
    if not crushftp:
        return (
            [_NGX_PROXY_APP_COOKIE],
            [_NGX_PROXY_X_REAL_IP, _NGX_PROXY_X_FORWARDED_FOR],
            [_NGX_PROXY_REDIRECT_OFF],
        )
    # CrushFTP: forward ONLY CrushAuth + currentAuth. Never bastion_session /
    # oauth2 JWTs (header too large → 502, or CrushFTP drops the session and
    # Absolute-redirects to the upstream IP login page).
    cookie_lines = [
        '        set $bastion_upstream_cookie '
        '"CrushAuth=$cookie_CrushAuth; currentAuth=$cookie_currentAuth";',
        "        proxy_set_header Cookie $bastion_upstream_cookie;",
    ]
    # Robotic login + browser must present the SAME IP to CrushFTP or it
    # invalidates CrushAuth (session IP lock).
    forwarded_ip_lines = [
        '        proxy_set_header X-Real-IP "";',
        '        proxy_set_header X-Forwarded-For "";',
    ]
    upstream_host_re = re_safe.escape(upstream_host)
    redirect_lines = [
        f"        proxy_redirect http://{upstream_host_esc}/ "
        f"https://{fqdn_esc}/;",
        f"        proxy_redirect https://{upstream_host_esc}/ "
        f"https://{fqdn_esc}/;",
        f"        proxy_redirect ~^https?://{upstream_host_re}(?::\\d+)?(/.*)$ "
        f"https://{fqdn_esc}$1;",
    ]
    return cookie_lines, forwarded_ip_lines, redirect_lines


def generate_subdomain_server_block(app: App, settings: Settings) -> str:
    """One HTTP server{} for front nginx (TLS offloaded). Includes hop + auth_request."""
    fqdn = (app.public_fqdn or "").strip()
    slug = app.slug
    if not _SAFE_SLUG.match(slug):
        raise ValueError(f"unsafe app slug for nginx: {slug!r}")
    raw_upstream = (app.upstream_url or "").strip()
    if not raw_upstream:
        raise ValueError(f"app {slug}: upstream_url required")
    # Origin only — path in upstream_url is ignored (avoids /web ↔ /web/ 301 loops).
    origin = upstream_origin(raw_upstream)
    upstream_host = _upstream_host(raw_upstream)
    portal = (settings.portal_domain or "portal.example.com").strip()
    fqdn_esc = _nginx_escape(fqdn)
    portal_esc = _nginx_escape(portal)
    upstream_host_esc = _nginx_escape(upstream_host)
    allow_eas = bool(getattr(app, "allow_activesync", False))
    crushftp = _is_crushftp_app(app)
    upstream_is_https = origin.lower().startswith("https://")
    tls_verify = resolve_upstream_tls_verify(app)
    # CrushFTP only for now: a chatty UI behind a Java TLS stack where a fresh
    # handshake per request dominates latency. Other apps keep `proxy_pass $var`
    # (their idle timeouts are unknown — Node/uvicorn close after 5 s).
    keepalive_seconds = int(getattr(settings, "crushftp_upstream_keepalive_seconds", 0) or 0)
    upstream_block = (
        _keepalive_upstream_block(
            slug=slug, origin=origin, keepalive_seconds=keepalive_seconds
        )
        if crushftp and keepalive_seconds > 0
        else None
    )
    keepalive = upstream_block is not None
    proxy_target = (
        f"{origin.split('://', 1)[0].lower()}://{_upstream_group_name(slug)}"
        if keepalive
        else origin
    )
    ssl_lines = _upstream_ssl_proxy_lines(
        upstream_is_https=upstream_is_https,
        crushftp=crushftp,
        tls_verify=tls_verify,
        ssl_name=upstream_host_esc if keepalive else None,
    )
    # Plain requests must not send "Connection: close" to a pooled upstream.
    connection_var = "$bastion_upstream_connection" if keepalive else "$connection_upgrade"
    cookie_lines, forwarded_ip_lines, redirect_lines = _upstream_cookie_forward_lines(
        crushftp=crushftp,
        upstream_host=upstream_host,
        upstream_host_esc=upstream_host_esc,
        fqdn_esc=fqdn_esc,
    )

    named_upstream = f"@app_upstream_{slug}"
    # Prefer X-Auth-Request-Email — same $upstream_http_x_auth_request_* vars the
    # portal already uses successfully with auth_request_set. Short X-Auth-Email
    # is still returned by FastAPI for clients that read it directly.
    auth_request_set_user_lines = [
        _NGX_AUTH_SET_USER,
        _NGX_AUTH_SET_APP,
        "        auth_request_set $auth_email $upstream_http_x_auth_request_email;",
        "        auth_request_set $auth_preferred $upstream_http_x_auth_preferred_username;",
        "        auth_request_set $auth_display $upstream_http_x_auth_display_name;",
        "        auth_request_set $auth_groups $upstream_http_x_auth_groups;",
        _NGX_AUTH_SET_SOURCE,
    ]
    # Identity from auth_request only (never $http_*) — trusted-header SSO for
    # upstreams (Zabbix REMOTE_USER via X-Remote-User, Open WebUI WEBUI_AUTH_TRUSTED_*,
    # Authelia-style apps, …).
    proxy_auth_header_lines = [
        _NGX_PROXY_X_AUTH_USER,
        _NGX_PROXY_X_AUTH_APP,
        "        proxy_set_header X-Auth-Email $auth_email;",
        "        proxy_set_header X-Auth-Preferred-Username $auth_preferred;",
        "        proxy_set_header X-Auth-Display-Name $auth_display;",
        "        proxy_set_header X-Auth-Groups $auth_groups;",
        _NGX_PROXY_X_AUTH_SOURCE,
        # Canonical identity for apps that read REMOTE_USER / AUTH_USER from
        # $http_x_remote_user (not X-Forwarded-User / X-Forwarded-For).
        _NGX_PROXY_X_REMOTE_USER,
        "        proxy_set_header X-Forwarded-Email $auth_email;",
        "        proxy_set_header X-Forwarded-User $auth_display;",
        "        proxy_set_header X-Forwarded-Preferred-Username $auth_preferred;",
        "        proxy_set_header X-Forwarded-Groups $auth_groups;",
    ]
    proxy_body_lines = [
        _NGX_PROXY_PASS_UPSTREAM,
        *redirect_lines,
        _NGX_PROXY_HTTP_VERSION,
        "        # Stream transfers both ways — with buffering on, nginx spools the",
        "        # whole upload to client_body_temp before forwarding (a 2G file",
        "        # would fill the container disk and CrushFTP sees nothing for",
        "        # minutes). Same directives as the legacy hand-written vhost.",
        _NGX_PROXY_BUFFERING_OFF,
        _NGX_PROXY_REQUEST_BUFFERING_OFF,
        # Response-header buffers (independent of proxy_buffering): Immich/oauth
        # Set-Cookie jars blow the default 4k/8k → 502 "upstream sent too big header".
        "        proxy_buffer_size 128k;",
        "        proxy_buffers 8 128k;",
        "        proxy_busy_buffers_size 256k;",
        # Needed for ws/wss (Immich socket.io, Teleport, …). Use the http{} map
        # $connection_upgrade — raw $http_connection is empty on HTTP/2 hops.
        "        proxy_set_header Upgrade $http_upgrade;",
        f"        proxy_set_header Connection {connection_var};",
        _NGX_PROXY_CONNECT_TIMEOUT_60,
        "        proxy_read_timeout 3600s;",
        "        proxy_send_timeout 3600s;",
        *ssl_lines,
        _NGX_PROXY_HOST,
        *forwarded_ip_lines,
        _NGX_PROXY_X_FORWARDED_PROTO,
        *cookie_lines,
        "        proxy_cookie_path / /;",
        f"        proxy_cookie_domain {upstream_host_esc} {fqdn_esc};",
        # Forward client Authorization for same-URL M2M (Basic/Bearer → upstream).
        _NGX_PROXY_AUTHORIZATION,
        *(
            ["        proxy_hide_header WWW-Authenticate;"]
            if crushftp
            else []
        ),
        "",
        *proxy_auth_header_lines,
    ]

    ip_http_lines, ip_server_lines = nginx_ip_filter_lines(app)

    lines = [
        *ip_http_lines,
        *(upstream_block or []),
        f"# [{slug}] subdomain_proxy — {fqdn} (generated from App DB)",
        "server {",
        "    listen 0.0.0.0:8080;",
        f"    server_name {fqdn_esc};",
        "",
        # One `modsecurity` in this server{} — the snippet includes the switch.
        # CrushFTP's named upstream inherits it (plus its own FP exclusions).
        "    include /etc/nginx/snippets/modsecurity-subdomain.conf;",
        "",
        "    absolute_redirect off;",
        "    port_in_redirect off;",
        "",
        f"    access_log /var/log/nginx/apps/{slug}.access.log app;",
        f"    error_log  /var/log/nginx/apps/{slug}.error.log warn;",
        "",
        "    # Empty defaults for log_format app (nginx 1.30+) before auth_request_set.",
        '    set $bastion_auth_err "";',
        '    set $bastion_auth_app "";',
        '    set $auth_email "";',
        '    set $auth_user "";',
        '    set $auth_app "";',
        '    set $auth_source "";',
        '    set $auth_preferred "";',
        '    set $auth_display "";',
        '    set $auth_groups "";',
        "",
        "    # Uploads — nginx default client_max_body_size is 1m: bigger bodies get",
        "    # 413 BEFORE reaching the app. CrushFTP symptom: transfer stalls while",
        "    # CrushFTP.log only shows getSessionTimeout keepalives (session counter",
        "    # draining) because the upload POST never arrives.",
        f"    client_max_body_size {'2G' if crushftp else '64m'};",
        "",
        "    set $bastion_app_upstream bastion-app:8000;",
        f'    set $app_upstream "{_nginx_escape(proxy_target)}";',
        # Literal FQDN — re-set on auth_request rewrite; never empty like $host
        # can be on the subrequest.
        f'    set $bastion_vhost_fqdn "{fqdn_esc}";',
        "",
        "    include /etc/nginx/snippets/subdomain_auth_common.conf;",
        "",
        *ip_server_lines,
        *server_error_pages_lines(),
        "",
        "    # Cookie hop — exact = beats any location ~ /\\. deny; never internal;",
        "    location = /.bastion/session-cookies {",
        _NGX_AUTH_REQUEST_OFF,
        _NGX_MODSECURITY_OFF,
        "        proxy_pass http://$bastion_app_upstream/api/internal/session-cookie-hop;",
        _NGX_PROXY_HTTP_VERSION,
        f"        proxy_set_header Host {portal_esc};",
        _NGX_PROXY_X_REAL_IP,
        _NGX_PROXY_X_FORWARDED_FOR,
        _NGX_PROXY_X_FORWARDED_PROTO,
        "        proxy_set_header X-Forwarded-Host $host;",
        _NGX_PROXY_COOKIE,
        "        proxy_pass_request_body off;",
        "    }",
        "",
        "    location = /.bastion/sso-session-mirror {",
        _NGX_AUTH_REQUEST_OFF,
        _NGX_MODSECURITY_OFF,
        "        proxy_pass http://$bastion_app_upstream/api/internal/sso-session-mirror;",
        _NGX_PROXY_HTTP_VERSION,
        f"        proxy_set_header Host {portal_esc};",
        _NGX_PROXY_X_REAL_IP,
        _NGX_PROXY_X_FORWARDED_FOR,
        _NGX_PROXY_X_FORWARDED_PROTO,
        "        proxy_set_header X-Forwarded-Host $host;",
        _NGX_PROXY_COOKIE,
        "        proxy_pass_request_body off;",
        "    }",
        "",
        "    # Edge liveness — must not depend on app upstream (smoke / monitoring).",
        "    location = /healthz {",
        _NGX_MODSECURITY_OFF,
        "        access_log off;",
        "        default_type text/plain;",
        "        return 200 'ok\\n';",
        "    }",
        "",
    ]
    # trusted_headers: app has no useful /auth/login on this Host — bounce to
    # portal so a bare bookmark cannot nest with auth_request error_page.
    # app_oidc: Immich/etc. use /auth/login (and sometimes /login) as their
    # OIDC callback — must fall through to location / (gate + proxy_pass).
    if normalize_sso_bridge(getattr(app, "sso_bridge", None)) == "app_oidc":
        lines.extend(
            [
                "    # app_oidc — keep /auth/login and /login on this Host (OIDC callback).",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "    # Never run auth_request on /auth/login here — 401 would 302 to",
                "    # /auth/login?rd=… on this Host and nest until the URL explodes.",
                "    location = /auth/login {",
                _NGX_AUTH_REQUEST_OFF,
                _NGX_MODSECURITY_OFF,
                f"        return 302 https://{portal_esc}/auth/login;",
                "    }",
                "    location = /login {",
                _NGX_AUTH_REQUEST_OFF,
                _NGX_MODSECURITY_OFF,
                f"        return 302 https://{portal_esc}/auth/login;",
                "    }",
                "",
            ]
        )
    if crushftp:
        # CrushFTP aborts TLS on directory URLs; force the explicit index file.
        lines.extend(
            [
                "    location = /WebInterface/new-ui {",
                _NGX_RETURN_CRUSH_UI,
                "    }",
                "    location = /WebInterface/new-ui/ {",
                _NGX_RETURN_CRUSH_UI,
                "    }",
                "    location = / {",
                _NGX_RETURN_CRUSH_UI,
                "    }",
                "",
            ]
        )
    if allow_eas:
        lines.extend(
            _activesync_locations(
                slug,
                upstream_is_https=upstream_is_https,
                upstream_tls_verify=tls_verify,
            )
        )
    lines.extend(
        _m2m_bypass_locations(
            app,
            ssl_lines=ssl_lines,
            forwarded_ip_lines=forwarded_ip_lines,
            cookie_lines=cookie_lines,
            redirect_lines=redirect_lines,
            fqdn_esc=fqdn_esc,
            upstream_host_esc=upstream_host_esc,
        )
    )
    if crushftp:
        # Auth gate only — CrushFTP Cookie filter is in the named location below.
        location_slash = [
            "    location / {",
            _NGX_MODSECURITY_OFF,
            *_AUTH_COOKIE_CAPTURE_LINES,
            "        auth_request /internal/subdomain-auth;",
            *_AUTH_REQUEST_DIAG_LINES,
            *auth_request_set_user_lines,
            f"        error_page 401 403 503 = @portal_redirect_{slug};",
            *_GATED_ERROR_PAGE_LINES,
            # Do not map CrushFTP/upstream 401 through @portal_redirect.
            "        proxy_intercept_errors off;",
            "",
            "        # Hand off AFTER auth — filtered Cookie must not share this location",
            "        # with auth_request (inherited proxy_set_header would starve the jar).",
            f"        try_files /nonexistent {named_upstream};",
            "    }",
            "",
            f"    location {named_upstream} {{",
            *_crushftp_named_modsecurity_lines(),
            "        proxy_intercept_errors off;",
            *proxy_body_lines,
            "    }",
            "",
            *_crushftp_function_api_locations(
                slug=slug,
                auth_request_set_user_lines=auth_request_set_user_lines,
                proxy_body_lines=proxy_body_lines,
            ),
        ]
    else:
        location_slash = [
            "    location / {",
            "        # SPA/API: CRS breaks grommunio.js responses and POST bodies.",
            _NGX_MODSECURITY_OFF,
            # Capture Cookie here (parent) — auth + proxy in same location.
            # Do NOT use return 418 → named gate: nested error_page breaks
            # @portal_redirect.
            *_AUTH_COOKIE_CAPTURE_LINES,
            "        auth_request /internal/subdomain-auth;",
            *_AUTH_REQUEST_DIAG_LINES,
            *auth_request_set_user_lines,
            f"        error_page 401 403 503 = @portal_redirect_{slug};",
            *_GATED_ERROR_PAGE_LINES,
            "        proxy_intercept_errors off;",
            "",
            *proxy_body_lines,
            "    }",
        ]

    lines.extend(location_slash)
    lines.extend(
        [
            "",
            f"    location @portal_redirect_{slug} {{",
            # fetch()/XHR (Sec-Fetch-Mode: cors): stay on this Host with 401 — a 302
            # to portal /auth/login triggers cross-origin CORS preflight (405).
            # JSON body: a bare `return 401` sends nginx's default HTML page.
            "        default_type application/json;",
            "        if ($bastion_unauth_return_401 = 1) {",
            f"            return 401 '{_UNAUTH_FETCH_BODY}';",
            "        }",
            # Portal session OK but upstream robotic cookie missing — vault impersonate
            # (same path as catalogue tile) instead of the upstream login page.
            "        if ($bastion_auth_err = no-app-session) {",
            f"            return 302 https://{portal_esc}/api/internal/impersonate/{slug};",
            "        }",
            # Native bastion_session cutover: send browsers to /auth/login
            # (auth_request off on portal) — NOT bare /login which falls through
            # location / → portal_auth_check → bounce-back loop when subdomain
            # auth_request still returns 401.
            # bastion_sub=1: login must NOT bounce back to this Host.
            # ae=$bastion_auth_err: surface FastAPI X-Auth-Error for diagnostics.
            # Literal vhost FQDN (set above) — never raw $host from the request.
            f"        return 302 https://{portal_esc}/auth/login"
            "?rd=https://$bastion_vhost_fqdn$request_uri&bastion_sub=1&ae=$bastion_auth_err;",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines) + generate_redirect_server_block(app)


def generate_subdomain_apps_nginx(db: Session, settings: Settings) -> str:
    """Full nginx conf for all subdomain_proxy apps (front nginx include)."""
    header = [
        "# Generated by bastion-app — subdomain apps from App DB",
        "# Consumed by bastion-nginx (front). Product-agnostic: hop on every FQDN.",
        "# Do not edit by hand; Admin → Apps (exports + bastion-nginx reload auto).",
        "",
    ]
    blocks: list[str] = []
    for app in iter_subdomain_proxy_apps(db):
        blocks.append(generate_subdomain_server_block(app, settings))
    if not blocks:
        header.append("# (no enabled subdomain_proxy apps)")
        header.append("")
    return "\n".join(header + blocks)


def generate_subdomain_apps_inventory(db: Session, settings: Settings) -> dict[str, Any]:
    """JSON inventory for Traefik/edge routing during DMZ transition."""
    apps = iter_subdomain_proxy_apps(db)
    return {
        "portal_domain": settings.portal_domain,
        "hop_path": "/.bastion/session-cookies",
        "applications": [subdomain_app_inventory_entry(app, settings) for app in apps],
    }


def write_subdomain_apps_exports(db: Session, settings: Settings) -> dict[str, str]:
    """Write nginx conf + inventory under EXPORTS_DIR; prune stale per-app files."""
    exports_path = Path(settings.exports_dir)
    exports_path.mkdir(parents=True, exist_ok=True)
    conf_path = exports_path / "nginx-subdomain-apps.conf"
    inventory_path = exports_path / "subdomain-apps-inventory.json"
    per_app_dir = exports_path / "nginx-subdomain-apps"
    per_app_dir.mkdir(parents=True, exist_ok=True)

    conf_path.write_text(generate_subdomain_apps_nginx(db, settings), encoding="utf-8")
    inventory = generate_subdomain_apps_inventory(db, settings)
    inventory_path.write_text(
        json.dumps(inventory, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    keep: set[str] = set()
    for app in iter_subdomain_proxy_apps(db):
        name = f"{app.slug}.conf"
        keep.add(name)
        (per_app_dir / name).write_text(
            generate_subdomain_server_block(app, settings), encoding="utf-8"
        )
    for stale in per_app_dir.glob("*.conf"):
        if stale.name not in keep:
            stale.unlink(missing_ok=True)

    return {
        "nginx_subdomain_apps_conf": str(conf_path),
        "subdomain_apps_inventory": str(inventory_path),
        "nginx_subdomain_apps_dir": str(per_app_dir),
    }
