"""Admin → Groupes d'IP: named source-IP sets assignable to applications."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.admin.export import export_app_catalogue_files
from app.admin.infra_host_apply import request_host_apply
from app.database import get_db
from app.ip_access import (
    DESCRIPTION_MAX,
    NAME_MAX,
    IpGroupError,
    create_ip_group,
    delete_ip_group,
    entry_networks,
    list_ip_groups,
    update_ip_group,
)
from app.sso_settings import Settings, get_settings
from app.web.constants import APP_VERSION
from app.web.csrf import portal_signing_secret
from app.web.flash import base_template_context, flash_i18n
from app.web.templates import render
from app.web.user_context import require_admin

logger = logging.getLogger(__name__)

router = APIRouter(tags=["admin-ip-groups"], dependencies=[Depends(require_admin)])

_PATH = "/admin/ip-groups"


def _actor(user: Any) -> str:
    return getattr(user, "email", None) or getattr(user, "username", None) or "admin"


def _done(request: Request, settings: Settings, msgid: str, category: str, **kwargs):
    response = RedirectResponse(url=_PATH, status_code=302)
    flash_i18n(
        request, response, msgid, category, portal_signing_secret(settings), **kwargs
    )
    return response


def _publish(db: Session, settings: Settings) -> bool:
    """Regenerate the vhosts so a group change reaches nginx."""
    try:
        exported = export_app_catalogue_files(db, settings)
        return bool(request_host_apply(settings, exported_files=len(exported)).get("ok"))
    except Exception:
        logger.exception("nginx export after IP group change failed")
        return False


def _saved(request: Request, settings: Settings, published: bool, msgid: str, name: str):
    if not published:
        return _done(
            request,
            settings,
            "Groupe « {name} » enregistré, mais la configuration nginx n'a pas été "
            "appliquée. Voir Admin → Infrastructure.",
            "error",
            name=name,
        )
    return _done(request, settings, msgid, "success", name=name)


@router.get(_PATH)
def admin_ip_groups_page(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    groups = list_ip_groups(db)
    return render(
        "admin/ip_groups.html",
        **base_template_context(
            request,
            settings,
            APP_VERSION,
            groups=groups,
            networks={g.id: entry_networks(g.entries) for g in groups},
            name_max=NAME_MAX,
            description_max=DESCRIPTION_MAX,
        ),
    )


@router.post(_PATH)
def admin_ip_groups_create(
    request: Request,
    name: str = Form(""),
    description: str = Form(""),
    entries: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    try:
        group = create_ip_group(
            db, name=name, description=description, entries=entries, actor=_actor(user)
        )
    except IpGroupError as exc:
        return _done(request, settings, exc.msgid, "error", **exc.kwargs)
    # Not assigned yet: nothing to publish.
    return _done(request, settings, "Groupe « {name} » créé.", "success", name=group.name)


@router.post(_PATH + "/{group_id}/update")
def admin_ip_groups_update(
    group_id: int,
    request: Request,
    name: str = Form(""),
    description: str = Form(""),
    entries: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    try:
        group = update_ip_group(
            db,
            group_id,
            name=name,
            description=description,
            entries=entries,
            actor=_actor(user),
        )
    except IpGroupError as exc:
        db.rollback()
        return _done(request, settings, exc.msgid, "error", **exc.kwargs)
    published = _publish(db, settings) if group.apps else True
    return _saved(request, settings, published, "Groupe « {name} » enregistré.", group.name)


@router.post(_PATH + "/{group_id}/delete")
def admin_ip_groups_delete(
    group_id: int,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    try:
        name = delete_ip_group(db, group_id, actor=_actor(user))
    except IpGroupError as exc:
        return _done(request, settings, exc.msgid, "error", **exc.kwargs)
    return _done(request, settings, "Groupe « {name} » supprimé.", "success", name=name)
