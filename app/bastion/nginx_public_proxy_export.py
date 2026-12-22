"""Generate front-nginx server blocks for public_proxy apps (no bastion auth).

Target: Traefik/edge terminates TLS → bastion-nginx:8080 (Host-based) → upstream.
Deliberately no auth_request, oauth2-proxy, hop, or FastAPI /internal/* dependency.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app import re_safe
from app.access_modes import normalize_access_mode
from app.bastion.m2m_policy import nginx_location_specs
from app.bastion.nginx_error_pages import error_page_lines, server_error_pages_lines
from app.bastion.public_proxy_sso_gate import gated_paths_for_app, gated_secret_for_app
from app.bastion.redirect_fqdns import active_redirect_fqdns, generate_redirect_server_block
from app.bastion.upstream_proxy import upstream_origin
from app.bastion.upstream_tls import (
    nginx_proxy_ssl_verify_directive,
    resolve_upstream_tls_verify,
)
from app.ip_access import nginx_ip_filter_lines
from app.models import App
from app.sso_settings import Settings, get_settings

_SAFE_SLUG = re_safe.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

# Declared in the export itself (not in the image's rate-limit includes), so a
# newer export still passes ``nginx -t`` on an older bastion-nginx image.
_RATE_ZONE = "bastion_public_proxy"

# error_page lines for a gated location — 401/403/503 go to the portal redirect
# instead of the static HTML page (same split as subdomain_proxy).
_GATED_ERROR_PAGE_LINES = error_page_lines("html", indent="        ", exclude=(401, 403, 503))


def iter_public_proxy_apps(db: Session) -> list[App]:
    """Enabled apps with public_proxy + public_fqdn (ordered by slug)."""
    apps = db.query(App).filter_by(enabled=True).order_by(App.slug).all()
    out: list[App] = []
    for app in apps:
        if normalize_access_mode(app.access_mode) != "public_proxy":
            continue
        if not (app.public_fqdn or "").strip():
            continue
        out.append(app)
    return out


def _upstream_host(upstream_url: str) -> str:
    host = urlparse((upstream_url or "").strip()).hostname
    return host or "127.0.0.1"


def _nginx_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def public_proxy_inventory_entry(app: App) -> dict[str, Any]:
    fqdn = (app.public_fqdn or "").strip()
    return {
        "slug": app.slug,
        "label": app.label,
        "public_fqdn": fqdn,
        "redirect_fqdns": active_redirect_fqdns(app),
        "upstream_url": (app.upstream_url or "").rstrip("/") + "/",
        "upstream_host": _upstream_host(app.upstream_url or ""),
        "access_mode": "public_proxy",
        "bastion_auth": False,
        "sso_gated_paths": gated_paths_for_app(app),
    }


def _gated_location_specs(paths: list[str]) -> list[tuple[str, str]]:
    """``nginx_location_specs`` plus the bare (no trailing slash) exact match
    for every prefix entry.

    nginx_location_specs() alone emits only ``^~ /admin/``: a request to the
    bare ``/admin`` (no trailing slash) would then fall through to the public
    ``location /`` instead of the SSO gate — fail-open, the wrong direction
    for a gate (M2M bypass paths use the same helper safely: there, missing
    the bare form only means that one path keeps requiring SSO).
    """
    specs = nginx_location_specs(paths)
    seen = {key for key, _ in specs}
    for p in paths:
        if not p.endswith("/"):
            continue
        bare = p.rstrip("/")
        key = f"= {bare}"
        if bare and key not in seen:
            seen.add(key)
            specs.append((key, "prefix"))
    return specs


def _sso_gated_locations(
    *,
    specs: list[tuple[str, str]],
    slug: str,
    ssl_lines: list[str],
    secret: str | None = None,
) -> list[str]:
    """auth_request-gated locations on an otherwise-public vhost.

    Same auth backend + cookie capture as subdomain_proxy's location /, scoped
    to the declared paths only. Identity headers are forwarded to the upstream
    the same way (trusted-header SSO), never from raw $http_*. ``secret``, when
    set, is forwarded as X-Bastion-Secret so the upstream can additionally check
    the X-Auth-* headers came through this proxy (optional on its side).
    """
    secret_lines = (
        [f'        proxy_set_header X-Bastion-Secret "{_nginx_escape(secret)}";']
        if secret
        else []
    )
    lines: list[str] = []
    for spec, _kind in specs:
        lines.extend(
            [
                f"    location {spec} {{",
                "        modsecurity off;",
                "        # Snapshot from cookie module — no if{} / map cycle / 418 gate.",
                "        set $bastion_pass_session $cookie_bastion_session;",
                "        set $bastion_pass_cookie $http_cookie;",
                '        set $bastion_auth_cookie '
                '"bastion_session=$bastion_pass_session; $bastion_pass_cookie";',
                "        auth_request /internal/subdomain-auth;",
                "        auth_request_set $bastion_auth_err $upstream_http_x_auth_error;",
                "        auth_request_set $bastion_auth_app $upstream_http_x_auth_app;",
                "        auth_request_set $auth_user $upstream_http_x_auth_user;",
                "        auth_request_set $auth_app $upstream_http_x_auth_app;",
                "        auth_request_set $auth_email $upstream_http_x_auth_request_email;",
                "        auth_request_set $auth_preferred "
                "$upstream_http_x_auth_preferred_username;",
                "        auth_request_set $auth_display $upstream_http_x_auth_display_name;",
                "        auth_request_set $auth_groups $upstream_http_x_auth_groups;",
                "        auth_request_set $auth_source $upstream_http_x_auth_source;",
                f"        error_page 401 403 503 = @portal_redirect_{slug};",
                *_GATED_ERROR_PAGE_LINES,
                "        proxy_intercept_errors off;",
                "",
                "        proxy_pass $app_upstream;",
                "        proxy_redirect off;",
                "        proxy_http_version 1.1;",
                "        proxy_set_header Upgrade $http_upgrade;",
                "        proxy_set_header Connection $connection_upgrade;",
                "        proxy_buffering off;",
                "        proxy_request_buffering off;",
                "        proxy_read_timeout 3600s;",
                "        proxy_send_timeout 3600s;",
                *ssl_lines,
                "        proxy_set_header Host $host;",
                "        proxy_set_header X-Real-IP $remote_addr;",
                "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
                "        proxy_set_header X-Forwarded-Proto $bastion_forwarded_proto;",
                "        proxy_set_header X-Forwarded-Host $host;",
                "        proxy_set_header X-Auth-User $auth_user;",
                "        proxy_set_header X-Auth-App $auth_app;",
                "        proxy_set_header X-Auth-Email $auth_email;",
                "        proxy_set_header X-Auth-Preferred-Username $auth_preferred;",
                "        proxy_set_header X-Auth-Display-Name $auth_display;",
                "        proxy_set_header X-Auth-Groups $auth_groups;",
                "        proxy_set_header X-Auth-Source $auth_source;",
                "        proxy_set_header X-Remote-User $bastion_remote_user;",
                *secret_lines,
                "    }",
                "",
            ]
        )
    return lines


def _portal_redirect_location(*, slug: str, portal_esc: str, fqdn_esc: str) -> list[str]:
    """Same unauth landing as subdomain_proxy — fetch()/XHR gets 401 in-place,
    a missing app session bounces to vault impersonate, else → portal login."""
    unauth_fetch_body = (
        '{"code":"unauthorized","message":"Authentification requise : '
        'reconnectez-vous sur le portail."}'
    )
    return [
        "",
        f"    location @portal_redirect_{slug} {{",
        "        default_type application/json;",
        "        if ($bastion_unauth_return_401 = 1) {",
        f"            return 401 '{unauth_fetch_body}';",
        "        }",
        "        if ($bastion_auth_err = no-app-session) {",
        f"            return 302 https://{portal_esc}/api/internal/impersonate/{slug};",
        "        }",
        f"        return 302 https://{portal_esc}/auth/login"
        "?rd=https://$bastion_vhost_fqdn$request_uri&bastion_sub=1&ae=$bastion_auth_err;",
        "    }",
    ]


def _rate_limit_server_lines(settings: Settings) -> list[str]:
    """``limit_req`` at server level: every location inherits it."""
    if not settings.public_proxy_rate_limit_rps:
        return []
    return [
        "    # Per-client-IP rate limit ($binary_remote_addr = client, after real_ip).",
        f"    limit_req zone={_RATE_ZONE} "
        f"burst={settings.public_proxy_rate_limit_burst} nodelay;",
        "    limit_req_status 429;",
        "",
    ]


def generate_public_proxy_server_block(app: App, settings: Settings | None = None) -> str:
    """One HTTP server{} for front nginx — transparent proxy, no auth.

    Unless the app declares ``sso_gated_paths`` (back-office carve-out on an
    otherwise public site): those paths get the same portal SSO as
    subdomain_proxy while the rest of the vhost (location /) stays public.
    """
    fqdn = (app.public_fqdn or "").strip()
    slug = app.slug
    if not _SAFE_SLUG.match(slug):
        raise ValueError(f"unsafe app slug for nginx: {slug!r}")
    raw_upstream = (app.upstream_url or "").strip()
    if not raw_upstream:
        raise ValueError(f"app {slug}: upstream_url required")
    origin = upstream_origin(raw_upstream)
    origin_esc = _nginx_escape(origin)
    fqdn_esc = _nginx_escape(fqdn)
    upstream_is_https = origin.lower().startswith("https://")
    tls_verify = resolve_upstream_tls_verify(app)
    gated_specs = _gated_location_specs(gated_paths_for_app(app))
    settings = settings or get_settings()
    gated_secret = gated_secret_for_app(app, settings) if gated_specs else None

    ssl_lines: list[str] = []
    if upstream_is_https:
        ssl_lines = [
            "        proxy_ssl_server_name on;",
            nginx_proxy_ssl_verify_directive(tls_verify),
        ]

    def _proxy_common(*, force_upgrade: bool) -> list[str]:
        conn = '"upgrade"' if force_upgrade else "$connection_upgrade"
        lines = [
            "        proxy_pass $app_upstream;",
            "        proxy_redirect off;",
            "        proxy_http_version 1.1;",
            "        proxy_set_header Upgrade $http_upgrade;",
            f"        proxy_set_header Connection {conn};",
            "        proxy_buffering off;",
            "        proxy_request_buffering off;",
            "        proxy_read_timeout 3600s;",
            "        proxy_send_timeout 3600s;",
            *ssl_lines,
            "        proxy_set_header Host $host;",
            "        proxy_set_header X-Real-IP $remote_addr;",
            "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "        proxy_set_header X-Forwarded-Proto $bastion_forwarded_proto;",
            "        proxy_set_header X-Forwarded-Host $host;",
        ]
        return lines

    ip_http_lines, ip_server_lines = nginx_ip_filter_lines(app)

    portal_esc = ""
    if gated_specs:
        portal = (settings.portal_domain or "portal.example.com").strip()
        portal_esc = _nginx_escape(portal)

    lines = [
        *ip_http_lines,
        f"# [{slug}] public_proxy — {fqdn} (no bastion auth; generated from App DB)",
        "server {",
        "    listen 0.0.0.0:8080;",
        f"    server_name {fqdn_esc};",
        "",
        "    include /etc/nginx/snippets/modsecurity-public.conf;",
        "",
        "    absolute_redirect off;",
        "    port_in_redirect off;",
        "",
        f"    access_log /var/log/nginx/apps/{slug}.access.log app;",
        f"    error_log  /var/log/nginx/apps/{slug}.error.log warn;",
        "",
        "    # Empty defaults for log_format app (nginx 1.30+).",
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
        f'    set $app_upstream "{origin_esc}";',
        *(
            [
                f'    set $bastion_vhost_fqdn "{fqdn_esc}";',
                "    set $bastion_app_upstream bastion-app:8000;",
            ]
            if gated_specs
            else []
        ),
        "",
        *ip_server_lines,
        *_rate_limit_server_lines(settings),
        *server_error_pages_lines(auth_request_off=bool(gated_specs)),
        "",
        *(
            [
                "    include /etc/nginx/snippets/subdomain_auth_common.conf;",
                "",
                "    # SSO session-cookie hop (admin → portal → back) — same contract",
                "    # as subdomain_proxy, only wired up when sso_gated_paths is set.",
                "    location = /.bastion/session-cookies {",
                "        auth_request off;",
                "        modsecurity off;",
                "        proxy_pass http://$bastion_app_upstream/api/internal/session-cookie-hop;",
                "        proxy_http_version 1.1;",
                f"        proxy_set_header Host {portal_esc};",
                "        proxy_set_header X-Real-IP $remote_addr;",
                "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
                "        proxy_set_header X-Forwarded-Proto $bastion_forwarded_proto;",
                "        proxy_set_header X-Forwarded-Host $host;",
                "        proxy_set_header Cookie $http_cookie;",
                "        proxy_pass_request_body off;",
                "    }",
                "",
                "    location = /.bastion/sso-session-mirror {",
                "        auth_request off;",
                "        modsecurity off;",
                "        proxy_pass http://$bastion_app_upstream/api/internal/sso-session-mirror;",
                "        proxy_http_version 1.1;",
                f"        proxy_set_header Host {portal_esc};",
                "        proxy_set_header X-Real-IP $remote_addr;",
                "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
                "        proxy_set_header X-Forwarded-Proto $bastion_forwarded_proto;",
                "        proxy_set_header X-Forwarded-Host $host;",
                "        proxy_set_header Cookie $http_cookie;",
                "        proxy_pass_request_body off;",
                "    }",
                "",
            ]
            if gated_specs
            else []
        ),
        "    # Optional health probe — no auth",
        "    location = /healthz {",
        "        modsecurity off;",
        "        access_log off;",
        "        proxy_pass $app_upstream/;",
        "        proxy_redirect off;",
        "        proxy_http_version 1.1;",
        "        proxy_set_header Host $host;",
        "        proxy_read_timeout 60s;",
        "        proxy_send_timeout 60s;",
        *ssl_lines,
        "    }",
        "",
        "    # Teleport terminal streaming /connect/ws — force Connection: upgrade",
        "    location ~* ^/v1/webapi/.*/connect/ws {",
        *_proxy_common(force_upgrade=True),
        "    }",
        "",
        *(
            [
                "    # Declared SSO-gated path(s) (sso_gated_paths) — portal auth required;",
                "    # must come before location / (longest-prefix match already wins, but",
                "    # these are explicit so the carve-out is easy to find in the conf).",
                *_sso_gated_locations(
                    specs=gated_specs, slug=slug, ssl_lines=ssl_lines, secret=gated_secret
                ),
            ]
            if gated_specs
            else []
        ),
        "    # Main route — transparent proxy, no bastion authentication",
        "    location / {",
        *_proxy_common(force_upgrade=False),
        "    }",
        *(
            _portal_redirect_location(slug=slug, portal_esc=portal_esc, fqdn_esc=fqdn_esc)
            if gated_specs
            else []
        ),
        "}",
        "",
    ]
    return "\n".join(lines) + generate_redirect_server_block(app)


def generate_public_proxy_apps_nginx(db: Session, settings: Settings | None = None) -> str:
    """Full nginx conf for all public_proxy apps (front nginx include)."""
    header = [
        "# Generated by bastion-app — public_proxy apps from App DB",
        "# No bastion authentication (SSO / RBAC / FastAPI internal), except any",
        "# declared sso_gated_paths carve-out. Do not edit by hand.",
        "",
    ]
    settings = settings or get_settings()
    blocks: list[str] = []
    for app in iter_public_proxy_apps(db):
        blocks.append(generate_public_proxy_server_block(app, settings))
    if not blocks:
        header.append("# (no enabled public_proxy apps)")
        header.append("")
    elif settings.public_proxy_rate_limit_rps:
        # http{} level, once for all the vhosts of this file.
        header.append(
            f"limit_req_zone $binary_remote_addr zone={_RATE_ZONE}:10m "
            f"rate={settings.public_proxy_rate_limit_rps}r/s;"
        )
        header.append("")
    return "\n".join(header + blocks)


def generate_public_proxy_apps_inventory(db: Session) -> dict[str, Any]:
    apps = iter_public_proxy_apps(db)
    return {
        "bastion_auth": False,
        "applications": [public_proxy_inventory_entry(app) for app in apps],
    }


def write_public_proxy_apps_exports(db: Session, settings: Settings) -> dict[str, str]:
    """Write nginx conf + inventory under EXPORTS_DIR; prune stale per-app files."""
    exports_path = Path(settings.exports_dir)
    exports_path.mkdir(parents=True, exist_ok=True)
    conf_path = exports_path / "nginx-public-proxy-apps.conf"
    inventory_path = exports_path / "public-proxy-apps-inventory.json"
    per_app_dir = exports_path / "nginx-public-proxy-apps"
    per_app_dir.mkdir(parents=True, exist_ok=True)

    conf_path.write_text(generate_public_proxy_apps_nginx(db, settings), encoding="utf-8")
    inventory = generate_public_proxy_apps_inventory(db)
    inventory_path.write_text(
        json.dumps(inventory, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    keep: set[str] = set()
    for app in iter_public_proxy_apps(db):
        name = f"{app.slug}.conf"
        keep.add(name)
        (per_app_dir / name).write_text(
            generate_public_proxy_server_block(app, settings), encoding="utf-8"
        )
    for stale in per_app_dir.glob("*.conf"):
        if stale.name not in keep:
            stale.unlink(missing_ok=True)

    return {
        "nginx_public_proxy_apps_conf": str(conf_path),
        "public_proxy_apps_inventory": str(inventory_path),
        "nginx_public_proxy_apps_dir": str(per_app_dir),
    }
