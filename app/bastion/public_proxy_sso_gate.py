"""Declarative SSO-gated paths on public_proxy apps.

A public_proxy app is unauthenticated by default (no auth_request, no portal
redirect — see nginx_public_proxy_export.py). ``sso_gated_paths`` lets a few
paths on that same vhost (e.g. a showcase site's /admin back-office) go
through the same portal SSO as subdomain_proxy, while the rest of the site
stays public. No product-name heuristics: the path list lives on the App row
and is configured in the admin UI.

Reuses the generic path validation/location-spec helpers from m2m_policy
(the rules — length, forbidden chars, prefix-vs-exact nginx mapping — are
product-agnostic there too; only the semantics differ: bypass paths skip
SSO, gated paths require it).
"""

from __future__ import annotations

from typing import Any

from app.access_modes import normalize_access_mode
from app.bastion.m2m_policy import (
    MAX_BYPASS_PATHS,
    nginx_location_specs,
    normalize_bypass_paths,
    serialize_bypass_paths,
)

MAX_GATED_PATHS = MAX_BYPASS_PATHS

__all__ = [
    "MAX_GATED_PATHS",
    "nginx_location_specs",
    "normalize_gated_paths",
    "serialize_gated_paths",
    "sso_gate_flags_for",
    "gated_paths_for_app",
]


def normalize_gated_paths(raw: str | list[str] | None) -> tuple[list[str], list[str]]:
    """Return ``(valid_paths, error_messages)`` — same rules as M2M bypass paths."""
    return normalize_bypass_paths(raw)


def serialize_gated_paths(paths: list[str]) -> str | None:
    return serialize_bypass_paths(paths)


def sso_gate_flags_for(
    access_mode: str | None,
    *,
    sso_gated_paths: str | list[str] | None = None,
) -> dict[str, Any]:
    """Coerce the gated-paths field: only meaningful on public_proxy."""
    if normalize_access_mode(access_mode) != "public_proxy":
        return {"sso_gated_paths": None}
    paths, _errs = normalize_gated_paths(sso_gated_paths)
    return {"sso_gated_paths": serialize_gated_paths(paths)}


def gated_paths_for_app(app: Any) -> list[str]:
    raw = getattr(app, "sso_gated_paths", None)
    paths, _ = normalize_gated_paths(raw)
    return paths
