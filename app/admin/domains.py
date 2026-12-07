"""Admin → Domaines: managed apex domains for public publication + ACME."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.acme.certificate_domain_service import (
    STATUS_VALID,
    list_certificate_domains,
)
from app.acme.settings_service import get_acme_config
from app.database import get_db
from app.managed_domain_service import (
    CHALLENGE_AUTO,
    ManagedDomainError,
    any_acme_enabled,
    apps_by_domain,
    create_managed_domain,
    delete_managed_domain,
    list_managed_domains,
    match_managed_domain,
    set_default_managed_domain,
    update_managed_domain,
    update_managed_domain_acme,
)
from app.sso_settings import Settings, get_settings
from app.web.constants import APP_VERSION
from app.web.csrf import portal_signing_secret
from app.web.flash import base_template_context, flash_i18n
from app.web.templates import render
from app.web.user_context import require_admin

router = APIRouter(tags=["admin-domains"], dependencies=[Depends(require_admin)])

_PATH = "/admin/domains"


def _actor(user: Any) -> str:
    return getattr(user, "email", None) or getattr(user, "username", None) or "admin"


def _flash_error(request: Request, response, exc: ManagedDomainError, settings: Settings) -> None:
    flash_i18n(
        request,
        response,
        exc.msgid,
        "error",
        portal_signing_secret(settings),
        **exc.kwargs,
    )


def _cert_counts(db: Session, domains: list) -> dict[int, dict[str, int]]:
    out = {row.id: {"total": 0, "valid": 0} for row in domains}
    for cert in list_certificate_domains(db):
        row = match_managed_domain(cert.domain.removeprefix("*."), domains)
        if row is None:
            continue
        out[row.id]["total"] += 1
        if cert.status == STATUS_VALID:
            out[row.id]["valid"] += 1
    return out


@router.get(_PATH)
def admin_domains_page(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    domains = list_managed_domains(db, settings)
    apps = apps_by_domain(db, domains)
    certs = _cert_counts(db, domains)
    cfg = get_acme_config(db)
    return render(
        "admin/domains.html",
        **base_template_context(
            request,
            settings,
            APP_VERSION,
            domains=domains,
            apps_by_domain=apps,
            cert_counts=certs,
            acme_cfg=cfg,
            acme_active=any_acme_enabled(db, settings),
            has_default=any(d.is_default for d in domains),
        ),
    )


@router.post(_PATH)
def admin_domains_create(
    request: Request,
    domain: str = Form(""),
    challenge: str = Form("dns-01"),
    cf_zone_id: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    response = RedirectResponse(url=_PATH, status_code=302)
    try:
        row = create_managed_domain(
            db,
            settings,
            domain=domain,
            challenge=challenge,
            cf_zone_id=cf_zone_id,
            actor=_actor(user),
        )
    except ManagedDomainError as exc:
        _flash_error(request, response, exc, settings)
        return response
    flash_i18n(
        request,
        response,
        "Domaine « {domain} » ajouté — publiez une application dessus depuis Apps.",
        "success",
        portal_signing_secret(settings),
        domain=row.domain,
    )
    return response


@router.post(_PATH + "/{domain_id}/update")
def admin_domains_update(
    domain_id: int,
    request: Request,
    challenge: str | None = Form(None),
    cf_zone_id: str | None = Form(None),
    enabled: str | None = Form(None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    response = RedirectResponse(url=_PATH, status_code=302)
    try:
        row = update_managed_domain(
            db,
            settings,
            domain_id,
            challenge=challenge,
            cf_zone_id=cf_zone_id,
            enabled=enabled in ("on", "true", "1"),
            actor=_actor(user),
        )
    except ManagedDomainError as exc:
        _flash_error(request, response, exc, settings)
        return response
    flash_i18n(
        request,
        response,
        "Domaine « {domain} » enregistré.",
        "success",
        portal_signing_secret(settings),
        domain=row.domain,
    )
    return response


@router.post(_PATH + "/{domain_id}/acme")
def admin_domains_acme_update(
    domain_id: int,
    request: Request,
    challenge: str = Form(CHALLENGE_AUTO),
    acme_enabled: str = Form("inherit"),
    acme_ca: str = Form(""),
    cf_zone_id: str = Form(""),
    cf_account_id: str = Form(""),
    cf_token: str = Form(""),
    clear_cf_token: str | None = Form(None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    """Per-domain ACME configuration, edited from Admin → ACME."""
    response = RedirectResponse(url=f"/admin/acme#domain-{domain_id}", status_code=302)
    try:
        row = update_managed_domain_acme(
            db,
            settings,
            domain_id,
            challenge=challenge,
            acme_enabled=acme_enabled,
            acme_ca=acme_ca,
            cf_zone_id=cf_zone_id,
            cf_account_id=cf_account_id,
            cf_token=cf_token or None,
            clear_cf_token=clear_cf_token in ("on", "true", "1"),
            actor=_actor(user),
        )
    except ManagedDomainError as exc:
        _flash_error(request, response, exc, settings)
        return response
    flash_i18n(
        request,
        response,
        "Configuration ACME du domaine « {domain} » enregistrée.",
        "success",
        portal_signing_secret(settings),
        domain=row.domain,
    )
    return response


@router.post(_PATH + "/{domain_id}/default")
def admin_domains_set_default(
    domain_id: int,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    response = RedirectResponse(url=_PATH, status_code=302)
    try:
        row = set_default_managed_domain(db, settings, domain_id, actor=_actor(user))
    except ManagedDomainError as exc:
        _flash_error(request, response, exc, settings)
        return response
    flash_i18n(
        request,
        response,
        "« {domain} » est maintenant le domaine par défaut.",
        "success",
        portal_signing_secret(settings),
        domain=row.domain,
    )
    return response


@router.post(_PATH + "/{domain_id}/delete")
def admin_domains_delete(
    domain_id: int,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    response = RedirectResponse(url=_PATH, status_code=302)
    try:
        name = delete_managed_domain(db, settings, domain_id, actor=_actor(user))
    except ManagedDomainError as exc:
        _flash_error(request, response, exc, settings)
        return response
    flash_i18n(
        request,
        response,
        "Domaine « {domain} » supprimé.",
        "success",
        portal_signing_secret(settings),
        domain=name,
    )
    return response
