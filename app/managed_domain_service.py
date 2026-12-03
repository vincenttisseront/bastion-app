"""Managed apex domains — several DNS domains for public publication + ACME.

Backward compatible by design:

* ``App.public_fqdn`` is unchanged and stays the source of truth; an app
  belongs to the managed domain that is the longest suffix of its FQDN.
* The default domain (parent of the portal FQDN) is created lazily with
  ``challenge='auto'`` and no zone, i.e. exactly the legacy ACME behaviour.
* FQDNs outside every managed domain keep working (free FQDN, global ACME).
* Per-domain ACME settings (activation, CA, Cloudflare token / account /
  zone) are optional overrides: an empty field inherits Admin → ACME.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app import re_safe
from app.audit import log_action
from app.bastion.nginx_known_hosts_export import normalize_hostname
from app.models import App, ManagedDomain, utcnow
from app.sso_settings import Settings

logger = logging.getLogger(__name__)

CHALLENGE_AUTO = "auto"
CHALLENGE_DNS = "dns-01"
CHALLENGE_HTTP = "http-01"
CHALLENGES = (CHALLENGE_AUTO, CHALLENGE_DNS, CHALLENGE_HTTP)

ACME_CA_INHERIT = ""
ACME_CAS = ("letsencrypt", "letsencrypt_test")
ACME_ENABLED_INHERIT = "inherit"
SOURCE_DOMAIN = "domain"
SOURCE_GLOBAL = "global"
SOURCE_NONE = "none"

_LABEL_RE = re_safe.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_CF_ZONE_RE = re_safe.compile(r"^[0-9a-f]{32}$")
_PUBLIC_MODES = ("subdomain_proxy", "public_proxy")


class ManagedDomainError(ValueError):
    """User-facing error; ``msgid`` is a French i18n key (``kwargs`` format it)."""

    def __init__(self, msgid: str, **kwargs: Any) -> None:
        super().__init__(msgid.format(**kwargs) if kwargs else msgid)
        self.msgid = msgid
        self.kwargs = kwargs


@dataclass(frozen=True)
class AcmeDomainHint:
    """Per-FQDN ACME hints derived from its managed domain."""

    domain: str
    is_default: bool
    challenge: str
    cf_zone_id: str
    acme_enabled: bool | None = None
    acme_ca: str = ""
    cf_account_id: str = ""
    has_own_token: bool = False


@dataclass(frozen=True)
class EffectiveAcmeConfig:
    """ACME settings that really apply to a managed domain (after inheritance).

    ``*_source`` is ``domain`` (override on the row), ``global`` (Admin →
    ACME) or ``none`` (nothing configured anywhere).
    """

    domain_id: int
    domain: str
    is_default: bool
    domain_enabled: bool
    challenge: str
    enabled: bool
    enabled_source: str
    acme_ca: str
    acme_ca_source: str
    cf_zone_id: str
    cf_zone_source: str
    cf_account_id: str
    cf_account_source: str
    token_configured: bool
    token_source: str


# ---------------------------------------------------------------------------
# Normalisation / validation
# ---------------------------------------------------------------------------


def _valid_labels(host: str) -> bool:
    labels = host.split(".")
    return all(_LABEL_RE.match(label) for label in labels)


def normalize_domain(raw: str | None) -> str:
    """Lowercase apex domain (``example.com``); raise on invalid input."""
    text = (raw or "").strip().lower().rstrip(".")
    if text.startswith("*."):
        raise ManagedDomainError(
            "Saisissez le domaine sans joker (ex. example.com)."
        )
    host = normalize_hostname(text) or ""
    if (
        not host
        or host != text
        or "." not in host
        or len(host) > 253
        or not _valid_labels(host)
        or host.rsplit(".", 1)[-1].isdigit()
    ):
        raise ManagedDomainError(
            "Domaine invalide — ex. example.com (sans schéma ni chemin)."
        )
    return host


def normalize_cf_zone_id(raw: str | None) -> str:
    zone = (raw or "").strip().lower()
    if zone and not _CF_ZONE_RE.match(zone):
        raise ManagedDomainError(
            "Zone ID Cloudflare invalide (32 caractères hexadécimaux)."
        )
    return zone


def normalize_challenge(raw: str | None) -> str:
    value = (raw or CHALLENGE_AUTO).strip().lower()
    if value not in CHALLENGES:
        raise ManagedDomainError("Défi ACME invalide.")
    return value


def normalize_cf_account_id(raw: str | None) -> str:
    account = (raw or "").strip().lower()
    if account and not _CF_ZONE_RE.match(account):
        raise ManagedDomainError(
            "Account ID Cloudflare invalide (32 caractères hexadécimaux)."
        )
    return account


def normalize_acme_ca(raw: str | None) -> str:
    value = (raw or ACME_CA_INHERIT).strip().lower()
    if value not in (ACME_CA_INHERIT, *ACME_CAS):
        raise ManagedDomainError("Autorité ACME invalide.")
    return value


def normalize_acme_enabled(raw: str | None) -> bool | None:
    """Form value ``inherit`` / ``on`` / ``off`` → NULL / True / False."""
    value = (raw or ACME_ENABLED_INHERIT).strip().lower()
    if value == ACME_ENABLED_INHERIT:
        return None
    if value in ("on", "true", "1"):
        return True
    if value in ("off", "false", "0"):
        return False
    raise ManagedDomainError("Valeur d’activation ACME invalide.")


def _check_acme_fields(*, is_default: bool, challenge: str, cf_zone_id: str) -> None:
    # A secondary domain must state its challenge: "auto" would pick DNS-01
    # with the *global* zone, which can never validate another apex.
    if not is_default and challenge == CHALLENGE_AUTO:
        raise ManagedDomainError(
            "Choisissez DNS-01 ou HTTP-01 pour un domaine secondaire."
        )
    if not is_default and challenge == CHALLENGE_DNS and not cf_zone_id:
        raise ManagedDomainError(
            "Le Zone ID Cloudflare est requis en DNS-01 pour un domaine secondaire."
        )


# ---------------------------------------------------------------------------
# Default domain + lookups
# ---------------------------------------------------------------------------


def default_domain_name(portal_domain: str | None) -> str | None:
    """Parent of the portal FQDN (``portal.example.com`` → ``example.com``)."""
    from app.bastion.pending_host_service import is_placeholder_portal_domain
    from app.robotic.robotic_session_cookies import portal_sso_cookie_domain

    host = normalize_hostname(portal_domain or "") or ""
    if not host or is_placeholder_portal_domain(host) or "." not in host:
        return None
    return portal_sso_cookie_domain(host) or host


def ensure_default_managed_domain(
    db: Session, settings: Settings
) -> ManagedDomain | None:
    """Create the legacy default row once (portal parent, challenge auto)."""
    existing = db.query(ManagedDomain).filter_by(is_default=True).first()
    if existing is not None:
        return existing
    from app.setup_wizard_service import get_effective_portal_domain

    name = default_domain_name(get_effective_portal_domain(db, settings))
    if not name:
        return None
    row = db.query(ManagedDomain).filter_by(domain=name).first()
    if row is None:
        row = ManagedDomain(
            domain=name,
            is_default=True,
            enabled=True,
            challenge=CHALLENGE_AUTO,
            cf_zone_id="",
            updated_by="system",
        )
        db.add(row)
    else:
        row.is_default = True
        row.enabled = True
    db.commit()
    db.refresh(row)
    return row


def list_managed_domains(
    db: Session,
    settings: Settings | None = None,
    *,
    enabled_only: bool = False,
) -> list[ManagedDomain]:
    """Default first, then alphabetical. ``settings`` → ensure default row."""
    if settings is not None:
        ensure_default_managed_domain(db, settings)
    query = db.query(ManagedDomain)
    if enabled_only:
        query = query.filter(ManagedDomain.enabled.is_(True))
    rows = query.all()
    rows.sort(key=lambda r: (not r.is_default, r.domain))
    return rows


def enabled_domain_names(db: Session) -> list[str]:
    """Enabled managed apex names (no write — safe in read paths)."""
    return [r.domain for r in list_managed_domains(db, enabled_only=True)]


def match_managed_domain(
    fqdn: str | None, domains: list[ManagedDomain]
) -> ManagedDomain | None:
    """Longest managed domain that is ``fqdn`` itself or a parent of it."""
    host = normalize_hostname(fqdn or "") or ""
    if not host:
        return None
    best: ManagedDomain | None = None
    for row in domains:
        name = row.domain
        covers = host == name or host.endswith("." + name)
        if covers and (best is None or len(name) > len(best.domain)):
            best = row
    return best


def split_public_fqdn(
    fqdn: str | None, domains: list[ManagedDomain]
) -> tuple[str, str]:
    """``(host_part, domain)`` for the edit form; ``(fqdn, "")`` if unmanaged."""
    host = (fqdn or "").strip()
    row = match_managed_domain(host, [d for d in domains if d.enabled])
    if row is None or host.lower() == row.domain:
        return host, ""
    return host[: -(len(row.domain) + 1)], row.domain


def compose_public_fqdn(
    host_input: str | None,
    domain: str | None,
    domains: list[ManagedDomain],
) -> tuple[str | None, str | None]:
    """Build ``host.domain`` from the publication form.

    ``domain`` empty → legacy free FQDN (``host_input`` returned as-is).
    Returns ``(fqdn, error_msgid)``.
    """
    raw_host = (host_input or "").strip().lower().rstrip(".")
    picked = (domain or "").strip().lower()
    if not picked:
        return (host_input or "").strip() or None, None
    row = next((d for d in domains if d.domain == picked and d.enabled), None)
    if row is None:
        return None, "Domaine non géré ou désactivé."
    if not raw_host:
        return None, None
    # Accept a pasted full FQDN under the selected domain.
    if raw_host == row.domain:
        return None, "Saisissez le nom d’hôte (ex. app) sans le domaine."
    if raw_host.endswith("." + row.domain):
        raw_host = raw_host[: -(len(row.domain) + 1)]
    if not _valid_labels(raw_host):
        return None, "Nom d’hôte invalide (lettres, chiffres, tirets)."
    fqdn = f"{raw_host}.{row.domain}"
    if len(fqdn) > 253:
        return None, "Nom d’hôte invalide (lettres, chiffres, tirets)."
    return fqdn, None


def acme_hint_for_fqdn(db: Session, fqdn: str | None) -> AcmeDomainHint | None:
    row = match_managed_domain(
        (fqdn or "").removeprefix("*."), list_managed_domains(db, enabled_only=True)
    )
    if row is None:
        return None
    return AcmeDomainHint(
        domain=row.domain,
        is_default=bool(row.is_default),
        challenge=row.challenge or CHALLENGE_AUTO,
        cf_zone_id=(row.cf_zone_id or "").strip(),
        acme_enabled=row.acme_enabled,
        acme_ca=(row.acme_ca or "").strip(),
        cf_account_id=(row.cf_account_id or "").strip(),
        has_own_token=bool((row.cf_token_encrypted or "").strip()),
    )


def _global_acme(db: Session, settings: Settings) -> tuple[Any, bool]:
    from app.acme.settings_service import get_acme_config, resolve_cf_token

    cfg = get_acme_config(db)
    has_token = cfg.cf_token_configured or bool(resolve_cf_token(db, settings))
    return cfg, has_token


def _inherit(own: str, inherited: str) -> tuple[str, str]:
    if own:
        return own, SOURCE_DOMAIN
    if inherited:
        return inherited, SOURCE_GLOBAL
    return "", SOURCE_NONE


def effective_acme_config(
    db: Session,
    settings: Settings,
    row: ManagedDomain,
    *,
    global_acme: tuple[Any, bool] | None = None,
) -> EffectiveAcmeConfig:
    """Resolve the per-domain overrides against Admin → ACME."""
    cfg, global_token = global_acme or _global_acme(db, settings)
    own_token = bool((row.cf_token_encrypted or "").strip())
    if row.acme_enabled is None:
        enabled, enabled_source = bool(cfg.enabled), SOURCE_GLOBAL
    else:
        enabled, enabled_source = bool(row.acme_enabled), SOURCE_DOMAIN
    acme_ca, ca_source = _inherit((row.acme_ca or "").strip(), cfg.acme_ca)
    # The global zone belongs to the default apex only: a secondary domain
    # never inherits it (DNS-01 would target another zone).
    zone, zone_source = _inherit(
        (row.cf_zone_id or "").strip(), cfg.cf_zone_id if row.is_default else ""
    )
    # An own token means another Cloudflare account: never mix in the global one.
    account, account_source = _inherit(
        (row.cf_account_id or "").strip(), "" if own_token else cfg.cf_account_id
    )
    if own_token:
        token_configured, token_source = True, SOURCE_DOMAIN
    elif global_token:
        token_configured, token_source = True, SOURCE_GLOBAL
    else:
        token_configured, token_source = False, SOURCE_NONE
    return EffectiveAcmeConfig(
        domain_id=row.id,
        domain=row.domain,
        is_default=bool(row.is_default),
        domain_enabled=bool(row.enabled),
        challenge=row.challenge or CHALLENGE_AUTO,
        enabled=enabled,
        enabled_source=enabled_source,
        acme_ca=acme_ca or "letsencrypt",
        acme_ca_source=ca_source,
        cf_zone_id=zone,
        cf_zone_source=zone_source,
        cf_account_id=account,
        cf_account_source=account_source,
        token_configured=token_configured,
        token_source=token_source,
    )


def effective_acme_for_fqdn(
    db: Session, settings: Settings, fqdn: str | None
) -> tuple[bool, str]:
    """``(enabled, acme_ca)`` for one FQDN — global values outside managed domains."""
    cfg, has_token = _global_acme(db, settings)
    row = match_managed_domain(
        (fqdn or "").removeprefix("*."), list_managed_domains(db, enabled_only=True)
    )
    if row is None:
        return bool(cfg.enabled), cfg.acme_ca or "letsencrypt"
    eff = effective_acme_config(db, settings, row, global_acme=(cfg, has_token))
    return eff.enabled, eff.acme_ca


def any_acme_enabled(db: Session, settings: Settings) -> bool:
    """True when ACME runs somewhere: globally or on at least one domain."""
    from app.acme.settings_service import get_acme_config

    if get_acme_config(db).enabled:
        return True
    return any(
        r.acme_enabled is True for r in list_managed_domains(db, enabled_only=True)
    )


def resolve_domain_cf_token(row: ManagedDomain, settings: Settings) -> str | None:
    """Decrypted own Cloudflare token of a domain (None = inherit / unreadable)."""
    from app.secret_crypto import decrypt_secret

    cipher = (row.cf_token_encrypted or "").strip()
    if not cipher:
        return None
    try:
        return decrypt_secret(cipher, settings)
    except (ValueError, UnicodeError):
        logger.warning("acme: cannot decrypt cf_token_encrypted of %s", row.domain)
        return None


def apps_by_domain(
    db: Session, domains: list[ManagedDomain]
) -> dict[int, list[App]]:
    """Published apps (subdomain/public proxy) grouped by managed domain id."""
    out: dict[int, list[App]] = {row.id: [] for row in domains}
    apps = (
        db.query(App)
        .filter(App.public_fqdn.isnot(None))
        .order_by(App.slug)
        .all()
    )
    for app in apps:
        if (app.access_mode or "") not in _PUBLIC_MODES:
            continue
        row = match_managed_domain(app.public_fqdn, domains)
        if row is not None:
            out[row.id].append(app)
    return out


# ---------------------------------------------------------------------------
# Mutations
# ---------------------------------------------------------------------------


def _refresh_exports(db: Session, settings: Settings) -> None:
    from app.acme.settings_service import write_acme_runtime_env
    from app.bastion.acme_domains_export import write_acme_domains_export

    try:
        write_acme_domains_export(db, settings)
        write_acme_runtime_env(db, settings)
    except OSError:
        # Exports dir not writable (tests / read-only) — next ACME page rewrites it.
        pass


def create_managed_domain(
    db: Session,
    settings: Settings,
    *,
    domain: str,
    challenge: str,
    cf_zone_id: str,
    actor: str,
) -> ManagedDomain:
    ensure_default_managed_domain(db, settings)
    name = normalize_domain(domain)
    chall = normalize_challenge(challenge)
    zone = normalize_cf_zone_id(cf_zone_id)
    if db.query(ManagedDomain).filter_by(domain=name).first() is not None:
        raise ManagedDomainError("Le domaine « {domain} » existe déjà.", domain=name)
    is_default = db.query(ManagedDomain).filter_by(is_default=True).first() is None
    _check_acme_fields(is_default=is_default, challenge=chall, cf_zone_id=zone)
    row = ManagedDomain(
        domain=name,
        is_default=is_default,
        enabled=True,
        challenge=chall,
        cf_zone_id=zone,
        updated_by=actor,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    log_action(
        db,
        actor=actor,
        action="acme.managed_domain_created",
        target=name,
        details={"challenge": chall, "cf_zone_id_set": bool(zone)},
    )
    _refresh_exports(db, settings)
    return row


def _get_row(db: Session, domain_id: int) -> ManagedDomain:
    row = db.query(ManagedDomain).filter_by(id=domain_id).first()
    if row is None:
        raise ManagedDomainError("Domaine introuvable.")
    return row


def update_managed_domain(
    db: Session,
    settings: Settings,
    domain_id: int,
    *,
    enabled: bool,
    actor: str,
    challenge: str | None = None,
    cf_zone_id: str | None = None,
) -> ManagedDomain:
    """Domain state (+ challenge / zone when given; None keeps the value)."""
    row = _get_row(db, domain_id)
    chall = normalize_challenge(row.challenge if challenge is None else challenge)
    zone = normalize_cf_zone_id(row.cf_zone_id if cf_zone_id is None else cf_zone_id)
    _check_acme_fields(is_default=bool(row.is_default), challenge=chall, cf_zone_id=zone)
    if row.is_default and not enabled:
        raise ManagedDomainError("Le domaine par défaut ne peut pas être désactivé.")
    if not enabled and apps_by_domain(db, [row]).get(row.id):
        raise ManagedDomainError(
            "Domaine utilisé par des applications — déplacez-les avant de le désactiver."
        )
    previous = {
        "challenge": row.challenge,
        "cf_zone_id_set": bool(row.cf_zone_id),
        "enabled": bool(row.enabled),
    }
    row.challenge = chall
    row.cf_zone_id = zone
    row.enabled = enabled
    row.updated_by = actor
    row.updated_at = utcnow()
    if chall != previous["challenge"] and chall != CHALLENGE_AUTO:
        _retarget_certificate_providers(db, row, chall)
    db.commit()
    db.refresh(row)
    log_action(
        db,
        actor=actor,
        action="acme.managed_domain_updated",
        target=row.domain,
        details={
            "previous": previous,
            "new": {
                "challenge": chall,
                "cf_zone_id_set": bool(zone),
                "enabled": enabled,
            },
        },
    )
    _refresh_exports(db, settings)
    return row


def update_managed_domain_acme(
    db: Session,
    settings: Settings,
    domain_id: int,
    *,
    challenge: str,
    acme_enabled: str | None,
    acme_ca: str,
    cf_zone_id: str,
    cf_account_id: str,
    cf_token: str | None,
    clear_cf_token: bool,
    actor: str,
) -> ManagedDomain:
    """Per-domain ACME configuration (Admin → ACME, one form per domain)."""
    from app.secret_crypto import encrypt_secret, encryption_configured

    row = _get_row(db, domain_id)
    chall = normalize_challenge(challenge)
    enabled = normalize_acme_enabled(acme_enabled)
    ca = normalize_acme_ca(acme_ca)
    zone = normalize_cf_zone_id(cf_zone_id)
    account = normalize_cf_account_id(cf_account_id)
    _check_acme_fields(is_default=bool(row.is_default), challenge=chall, cf_zone_id=zone)
    token = (cf_token or "").strip()
    if token and not clear_cf_token and not encryption_configured(settings):
        raise ManagedDomainError(
            "Chiffrement Fernet non configuré — impossible de stocker le token CF"
        )
    previous = _acme_snapshot(row)
    row.challenge = chall
    row.acme_enabled = enabled
    row.acme_ca = ca
    row.cf_zone_id = zone
    row.cf_account_id = account
    if clear_cf_token:
        row.cf_token_encrypted = None
    elif token:
        row.cf_token_encrypted = encrypt_secret(token, settings)
    row.updated_by = actor
    row.updated_at = utcnow()
    if chall != previous["challenge"] and chall != CHALLENGE_AUTO:
        _retarget_certificate_providers(db, row, chall)
    db.commit()
    db.refresh(row)
    log_action(
        db,
        actor=actor,
        action="acme.managed_domain_updated",
        target=row.domain,
        details={"previous": previous, "new": _acme_snapshot(row)},
    )
    _refresh_exports(db, settings)
    return row


def _acme_snapshot(row: ManagedDomain) -> dict[str, Any]:
    """Audit view of the ACME fields — never the token itself."""
    return {
        "challenge": row.challenge,
        "acme_enabled": row.acme_enabled,
        "acme_ca": row.acme_ca or "",
        "cf_zone_id_set": bool(row.cf_zone_id),
        "cf_account_id_set": bool(row.cf_account_id),
        "cf_token_set": bool(row.cf_token_encrypted),
    }


def _retarget_certificate_providers(
    db: Session, row: ManagedDomain, challenge: str
) -> None:
    """Domain challenge changed → align existing per-FQDN ACME rows under it."""
    from app.acme.certificate_domain_service import (
        PROVIDER_DNS,
        PROVIDER_HTTP,
        is_wildcard,
        list_certificate_domains,
    )

    provider = PROVIDER_DNS if challenge == CHALLENGE_DNS else PROVIDER_HTTP
    for cert in list_certificate_domains(db):
        if is_wildcard(cert.domain):
            continue
        if match_managed_domain(cert.domain, [row]) is None:
            continue
        cert.provider_type = provider
        cert.updated_at = utcnow()


def set_default_managed_domain(
    db: Session, settings: Settings, domain_id: int, *, actor: str
) -> ManagedDomain:
    row = _get_row(db, domain_id)
    if not row.enabled:
        raise ManagedDomainError("Activez le domaine avant d’en faire le défaut.")
    for other in db.query(ManagedDomain).filter_by(is_default=True).all():
        if other.id != row.id:
            other.is_default = False
    row.is_default = True
    row.updated_by = actor
    db.commit()
    db.refresh(row)
    log_action(
        db,
        actor=actor,
        action="acme.managed_domain_updated",
        target=row.domain,
        details={"is_default": True},
    )
    _refresh_exports(db, settings)
    return row


def delete_managed_domain(
    db: Session, settings: Settings, domain_id: int, *, actor: str
) -> str:
    row = _get_row(db, domain_id)
    if row.is_default:
        raise ManagedDomainError("Le domaine par défaut ne peut pas être supprimé.")
    if apps_by_domain(db, [row]).get(row.id):
        raise ManagedDomainError(
            "Domaine utilisé par des applications — déplacez-les avant de le supprimer."
        )
    name = row.domain
    db.delete(row)
    db.commit()
    log_action(
        db,
        actor=actor,
        action="acme.managed_domain_deleted",
        target=name,
    )
    _refresh_exports(db, settings)
    return name


def managed_domain_to_dict(row: ManagedDomain, app_count: int = 0) -> dict[str, Any]:
    return {
        "id": row.id,
        "domain": row.domain,
        "is_default": bool(row.is_default),
        "enabled": bool(row.enabled),
        "challenge": row.challenge,
        "cf_zone_id_set": bool(row.cf_zone_id),
        "acme_enabled": row.acme_enabled,
        "acme_ca": row.acme_ca or "",
        "cf_account_id_set": bool(row.cf_account_id),
        "cf_token_set": bool(row.cf_token_encrypted),
        "app_count": app_count,
    }
