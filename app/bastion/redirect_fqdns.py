"""Redirect-only FQDNs attached to an app (``App.redirect_fqdns``).

Each alias gets a front-nginx server{} that answers ``301`` to
``https://<public_fqdn>$request_uri`` — no auth, no upstream. The canonical
``public_fqdn`` stays the only Host that reaches the app (SSO cookies, CSP,
``auth_request`` and upstream redirects all keep a single origin).

Aliases are listed in acme-domains.json (certificate + :443 terminator) and in
the known-hosts map (not reported as unknown Hosts).
"""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app import re_safe
from app.access_modes import FQDN_REQUIRED_ACCESS_MODES, normalize_access_mode
from app.bastion.nginx_known_hosts_export import normalize_hostname
from app.models import App

MAX_REDIRECT_FQDNS = 20
_SAFE_SLUG = re_safe.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SPLIT = re_safe.compile(r"[\s,;]+")


def redirect_fqdns_for_app(app: Any) -> list[str]:
    """Stored aliases (JSON list) — tolerant of empty / malformed values."""
    raw = getattr(app, "redirect_fqdns", None)
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    out: list[str] = []
    for item in data:
        host = normalize_hostname(str(item or ""))
        if host and "." in host and host not in out:
            out.append(host)
    return out


def active_redirect_fqdns(app: Any) -> list[str]:
    """Aliases actually served: only for proxy modes with a canonical FQDN."""
    if normalize_access_mode(getattr(app, "access_mode", None)) not in FQDN_REQUIRED_ACCESS_MODES:
        return []
    canonical = normalize_hostname(getattr(app, "public_fqdn", None))
    if not canonical:
        return []
    return [h for h in redirect_fqdns_for_app(app) if h != canonical]


def redirect_fqdns_text(app: Any) -> str:
    return "\n".join(redirect_fqdns_for_app(app))


def parse_redirect_fqdns(raw: str | None) -> tuple[list[str], list[str]]:
    """``(hosts, errors)`` from the textarea (one per line; commas/spaces ok)."""
    hosts: list[str] = []
    errors: list[str] = []
    for token in _SPLIT.split((raw or "").strip()):
        if not token:
            continue
        cleaned = token.strip().lower()
        if cleaned.startswith(("http://", "https://")):
            cleaned = cleaned.split("://", 1)[1].split("/", 1)[0]
        host = normalize_hostname(cleaned)
        if not host or "." not in host or ":" in cleaned or "*" in cleaned:
            errors.append(f"« {token} » n'est pas un nom de domaine valide.")
            continue
        if host not in hosts:
            hosts.append(host)
    if len(hosts) > MAX_REDIRECT_FQDNS:
        errors.append(f"{MAX_REDIRECT_FQDNS} domaines redirigés maximum.")
    return hosts, errors


def validate_redirect_fqdns(
    db: Session,
    *,
    hosts: list[str],
    canonical_fqdn: str | None,
    portal_domain: str | None,
    app_id: int | None,
) -> list[str]:
    """Collisions with the app's own FQDN, the portal and every other app."""
    errors: list[str] = []
    canonical = normalize_hostname(canonical_fqdn)
    portal = normalize_hostname(portal_domain)
    taken: dict[str, str] = {}
    for other in db.query(App).all():
        if app_id is not None and other.id == app_id:
            continue
        own = normalize_hostname(other.public_fqdn)
        if own:
            taken.setdefault(own, other.slug)
        for alias in redirect_fqdns_for_app(other):
            taken.setdefault(alias, other.slug)
    for host in hosts:
        if canonical and host == canonical:
            errors.append(f"« {host} » est déjà le domaine principal de cette application.")
        elif portal and host == portal:
            errors.append(f"« {host} » est le domaine du portail.")
        elif host in taken:
            errors.append(f"« {host} » est déjà utilisé par l'application {taken[host]}.")
    return errors


def serialize_redirect_fqdns(hosts: list[str]) -> str | None:
    return json.dumps(hosts) if hosts else None


def _nginx_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def generate_redirect_server_block(app: App) -> str:
    """server{} answering 301 → canonical FQDN for every alias ("" if none)."""
    aliases = active_redirect_fqdns(app)
    if not aliases:
        return ""
    slug = app.slug
    if not _SAFE_SLUG.match(slug):
        raise ValueError(f"unsafe app slug for nginx: {slug!r}")
    canonical = normalize_hostname(app.public_fqdn) or ""
    lines = [
        f"# [{slug}] redirect aliases → {canonical} (App.redirect_fqdns)",
        "server {",
        "    listen 0.0.0.0:8080;",
        f"    server_name {' '.join(aliases)};",
        "",
        "    absolute_redirect off;",
        "    port_in_redirect off;",
        "",
        f"    access_log /var/log/nginx/apps/{slug}.access.log app;",
        f"    error_log  /var/log/nginx/apps/{slug}.error.log warn;",
        "",
        "    # Empty defaults for log_format app (nginx 1.30+).",
        '    set $bastion_auth_err "";',
        '    set $auth_email "";',
        '    set $auth_user "";',
        '    set $auth_app "";',
        '    set $auth_source "";',
        '    set $auth_preferred "";',
        "",
        "    location / {",
        "        modsecurity off;",
        f'        return 301 "https://{_nginx_escape(canonical)}$request_uri";',
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)
