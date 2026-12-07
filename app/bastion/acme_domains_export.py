"""Export consolidated ACME domain list for the acme-companion sidecar.

All edge FQDNs: portal + subdomain_proxy + public_proxy + infra (Keycloak, …).
TLS on :443 terminates here then hops to :8080 (same Host / auth or infra proxy).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.bastion.nginx_known_hosts_export import normalize_hostname
from app.bastion.nginx_public_proxy_export import iter_public_proxy_apps
from app.bastion.nginx_subdomain_export import iter_subdomain_proxy_apps
from app.sso_settings import Settings

logger = logging.getLogger(__name__)

_FAMILY_ORDER = {
    "portal": 0,
    "subdomain_proxy": 1,
    "public_proxy": 2,
    "mta_sts": 3,
    "infra": 4,
}


def _load_infra_domains(settings: Settings) -> list[dict[str, Any]]:
    """FQDNs from Ansible export exports/infra-acme-domains.json (Keycloak, …)."""
    path = Path(settings.exports_dir) / "infra-acme-domains.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("acme: cannot read infra-acme-domains.json: %s", exc)
        return []
    if not isinstance(data, list):
        return []
    out: list[dict[str, Any]] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        fqdn = normalize_hostname(str(row.get("fqdn") or ""))
        if not fqdn:
            continue
        out.append(
            {
                "fqdn": fqdn,
                "slug": str(row.get("slug") or fqdn.split(".")[0] or "infra"),
                "family": "infra",
                "upstream_url": str(row.get("upstream_url") or ""),
            }
        )
    return out


def build_acme_domains_manifest(db: Session, settings: Settings) -> dict[str, Any]:
    domains: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(
        *,
        fqdn: str | None,
        slug: str,
        family: str,
        upstream_url: str = "",
    ) -> None:
        host = normalize_hostname(fqdn)
        if not host or host in seen:
            return
        seen.add(host)
        if upstream_url:
            upstream = (upstream_url or "").rstrip("/") + "/"
        else:
            upstream = ""
        domains.append(
            {
                "fqdn": host,
                "slug": slug,
                "family": family,
                "upstream_url": upstream,
            }
        )

    portal = normalize_hostname(settings.portal_domain)
    _add(fqdn=portal, slug="portal", family="portal")
    _collect_app_acme_domains(db, settings, _add)
    _collect_infra_acme_domains(settings, _add)

    domains.sort(key=lambda d: (_FAMILY_ORDER.get(d["family"], 9), d["fqdn"]))
    return {
        # Top-level default for older sidecars; per-domain ``challenge`` is authoritative.
        "challenge": "hybrid",
        "dns_api": "dns_cf",
        "scope": "all_bastion_hosts",
        "portal_domain": portal,
        "domains": domains,
    }


def _collect_app_acme_domains(db: Session, settings: Settings, add) -> None:
    from app.bastion.redirect_fqdns import active_redirect_fqdns

    by_family = (
        ("subdomain_proxy", iter_subdomain_proxy_apps(db)),
        ("public_proxy", iter_public_proxy_apps(db)),
    )
    for family, apps in by_family:
        for app in apps:
            add(
                fqdn=app.public_fqdn,
                slug=app.slug,
                family=family,
                upstream_url=app.upstream_url or "",
            )
    # Redirect aliases need a certificate + :443 terminator too (the 301 is
    # answered on :8080 behind it). Added after every canonical FQDN so an
    # alias never shadows another app's main domain.
    for family, apps in by_family:
        for app in apps:
            for alias in active_redirect_fqdns(app):
                add(fqdn=alias, slug=app.slug, family=family)
    try:
        from app.mail.mta_sts_service import iter_mta_sts_acme_domains

        for row in iter_mta_sts_acme_domains(db, settings):
            add(
                fqdn=row["fqdn"],
                slug=row.get("slug") or "mta-sts",
                family=row.get("family") or "mta_sts",
            )
    except Exception:
        logger.exception("acme: mta-sts domains skipped")


def _collect_infra_acme_domains(settings: Settings, add) -> None:
    for row in _load_infra_domains(settings):
        add(
            fqdn=row["fqdn"],
            slug=row["slug"],
            family="infra",
            upstream_url=row.get("upstream_url") or "",
        )


def _enrich_manifest_providers(
    db: Session, settings: Settings, manifest: dict[str, Any]
) -> dict[str, Any]:
    """Attach per-domain provider/challenge from CertificateDomain (hybrid ACME).

    Multi-domain: FQDNs under a managed domain also carry ``managed_domain``
    and, when that domain has its own Cloudflare zone (or is not the default
    one), ``cf_zone_id`` — reconcile-certs.sh exports it per FQDN so DNS-01
    never targets the global zone of another apex. No key → global zone.

    Per-domain ACME overrides follow the same rule (key absent = inherit the
    global value): ``acme_enabled``, ``acme_ca``, ``cf_account_id`` and
    ``cf_credentials`` — the name of ``acme-credentials/<domain>.env``
    holding the domain's own token (never the token itself: this manifest
    is readable by nginx).
    """
    from app.acme.certificate_domain_service import (
        get_certificate_domain,
        provider_challenge,
        resolve_provider_for_domain,
    )
    from app.managed_domain_service import acme_hint_for_fqdn

    for entry in manifest.get("domains") or []:
        if not isinstance(entry, dict):
            continue
        fqdn = str(entry.get("fqdn") or "").strip()
        if not fqdn:
            continue
        existing = get_certificate_domain(db, fqdn)
        provider = resolve_provider_for_domain(
            db, settings, fqdn, existing=existing
        )
        entry["provider"] = provider
        entry["challenge"] = provider_challenge(provider)
        hint = acme_hint_for_fqdn(db, fqdn)
        if hint is not None:
            entry["managed_domain"] = hint.domain
            if hint.cf_zone_id or not hint.is_default:
                entry["cf_zone_id"] = hint.cf_zone_id
            _add_acme_overrides(entry, hint)
    return manifest


def _add_acme_overrides(entry: dict[str, Any], hint: Any) -> None:
    if hint.acme_enabled is not None:
        entry["acme_enabled"] = bool(hint.acme_enabled)
    if hint.acme_ca:
        entry["acme_ca"] = hint.acme_ca
    if hint.has_own_token:
        entry["cf_credentials"] = hint.domain
        # Own token = own Cloudflare account: "" stops the global account.
        entry["cf_account_id"] = hint.cf_account_id
    elif hint.cf_account_id:
        entry["cf_account_id"] = hint.cf_account_id


def write_acme_domains_export(db: Session, settings: Settings) -> Path:
    exports = Path(settings.exports_dir)
    exports.mkdir(parents=True, exist_ok=True)
    path = exports / "acme-domains.json"
    manifest = _enrich_manifest_providers(
        db, settings, build_acme_domains_manifest(db, settings)
    )
    path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path
