"""Admin incident desk: queue, ticket chat, categories, recipients, Slack link."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.audit import admin_actor
from app.database import get_db
from app.models import TICKET_STATUSES
from app.request_client_ip import client_ip_from_request
from app.sso_settings import Settings, get_settings
from app.ticketing import service
from app.ticketing.settings_service import (
    TicketingSettingsError,
    ensure_ticketing_settings,
    record_slack_test,
    settings_view,
    update_ticketing_settings,
)
from app.web.constants import APP_VERSION
from app.web.csrf import portal_signing_secret, verify_csrf_token
from app.web.flash import base_template_context, flash_redirect
from app.web.openapi_responses import RESP_403, RESP_404
from app.web.templates import render
from app.web.user_context import require_admin

router = APIRouter(tags=["admin-tickets"], dependencies=[Depends(require_admin)])

_BASE = "/admin/tickets"
_SETTINGS = f"{_BASE}/settings"


def _require_csrf(request: Request, settings: Settings, csrf_token: str) -> None:
    if not verify_csrf_token(request, portal_signing_secret(settings), csrf_token):
        raise HTTPException(status_code=403, detail="Jeton CSRF invalide")  # NOSONAR


def _ticket_or_404(db: Session, ticket_id: int):
    ticket = service.get_ticket(db, ticket_id)
    if ticket is None:
        raise HTTPException(status_code=404, detail="Ticket introuvable")
    return ticket


def _labels() -> dict:
    return {
        "status_labels": service.ADMIN_STATUS_LABELS,
        "status_tones": service.STATUS_TONES,
        "priority_labels": service.PRIORITY_LABELS,
        "priority_tones": service.PRIORITY_TONES,
    }


def _agent_name(user) -> str:
    return getattr(user, "display_name", None) or admin_actor(user)


@router.get(_BASE)
def admin_tickets_list(
    request: Request,
    status: str = "active",
    category: str = "",
    q: str = "",
    page: int = 1,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    if status not in (*TICKET_STATUSES, "active", "all"):
        status = "active"
    category_id = int(category) if category.isdigit() else None
    rows, total = service.list_tickets(
        db, status=status, category_id=category_id, query=q[:200], page=page
    )
    ctx = base_template_context(
        request,
        settings,
        APP_VERSION,
        tickets=rows,
        total=total,
        page=max(1, page),
        page_size=service.PAGE_SIZE,
        status_filter=status,
        category_filter=category_id,
        query=q,
        counts=service.status_counts(db),
        categories=service.list_categories(db),
        ticketing=settings_view(ensure_ticketing_settings(db)),
        **_labels(),
    )
    return render("admin/tickets/list.html", **ctx)


# --- Settings (declared before /{ticket_id}) ----------------------------------


@router.get(_SETTINGS)
def admin_tickets_settings(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    from app.mail.smtp_service import smtp_configured
    from app.portal_settings_service import ensure_portal_settings

    try:
        smtp_ok = smtp_configured(ensure_portal_settings(db, settings))
    except Exception:  # noqa: BLE001
        smtp_ok = False
    ctx = base_template_context(
        request,
        settings,
        APP_VERSION,
        ticketing=settings_view(ensure_ticketing_settings(db)),
        categories=service.list_categories(db),
        smtp_ok=smtp_ok,
        events_path="/api/integrations/slack/events",
        portal_domain=(settings.portal_domain or "").strip(),
        **_labels(),
    )
    return render("admin/tickets/settings.html", **ctx)


@router.post(_SETTINGS, responses=RESP_403)
def admin_tickets_settings_save(
    request: Request,
    csrf_token: str = Form(""),
    enabled: str | None = Form(None),
    default_recipients: str = Form(""),
    notify_requester: str | None = Form(None),
    slack_mode: str = Form("off"),
    slack_channel_id: str = Form(""),
    slack_webhook_url: str = Form(""),
    slack_bot_token: str = Form(""),
    slack_signing_secret: str = Form(""),
    clear_slack_secrets: str | None = Form(None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    _require_csrf(request, settings, csrf_token)
    response = RedirectResponse(url=_SETTINGS, status_code=302)
    secret = portal_signing_secret(settings)
    try:
        update_ticketing_settings(
            db,
            settings,
            actor=admin_actor(user),
            ip_address=client_ip_from_request(request),
            enabled=enabled is not None,
            default_recipients=default_recipients,
            notify_requester=notify_requester is not None,
            slack_mode=slack_mode,
            slack_channel_id=slack_channel_id,
            slack_webhook_url=slack_webhook_url,
            slack_bot_token=slack_bot_token,
            slack_signing_secret=slack_signing_secret,
            clear_slack_secrets=clear_slack_secrets is not None,
        )
    except TicketingSettingsError as exc:
        db.rollback()
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(response, "Paramètres du support enregistrés.", "success", secret)
    return response


@router.post(f"{_SETTINGS}/slack-test", responses=RESP_403)
def admin_tickets_slack_test(
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    from app.ticketing.slack import test_connection

    _require_csrf(request, settings, csrf_token)
    row = ensure_ticketing_settings(db)
    ok, detail = test_connection(row, settings)
    record_slack_test(db, row, ok, None if ok else detail)
    response = RedirectResponse(url=f"{_SETTINGS}#slack", status_code=302)
    flash_redirect(
        response,
        detail if ok else f"Échec du test Slack : {detail}",
        "success" if ok else "error",
        portal_signing_secret(settings),
    )
    return response


@router.post(f"{_BASE}/categories", responses=RESP_403)
def admin_tickets_category_save(
    request: Request,
    csrf_token: str = Form(""),
    category_id: str = Form(""),
    name: str = Form(""),
    description: str = Form(""),
    recipients: str = Form(""),
    slack_channel_id: str = Form(""),
    default_priority: str = Form("normal"),
    enabled: str | None = Form(None),
    sort_order: str = Form("0"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    _require_csrf(request, settings, csrf_token)
    response = RedirectResponse(url=f"{_SETTINGS}#categories", status_code=302)
    secret = portal_signing_secret(settings)
    try:
        service.save_category(
            db,
            actor=admin_actor(user),
            ip_address=client_ip_from_request(request),
            category_id=int(category_id) if category_id.isdigit() else None,
            name=name,
            description=description,
            recipients=recipients,
            slack_channel_id=slack_channel_id,
            default_priority=default_priority,
            enabled=enabled is not None,
            sort_order=int(sort_order) if sort_order.lstrip("-").isdigit() else 0,
        )
    except service.TicketError as exc:
        db.rollback()
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(response, "Catégorie enregistrée.", "success", secret)
    return response


@router.post(f"{_BASE}/categories/{{category_id}}/delete", responses=RESP_403 | RESP_404)
def admin_tickets_category_delete(
    category_id: int,
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    _require_csrf(request, settings, csrf_token)
    response = RedirectResponse(url=f"{_SETTINGS}#categories", status_code=302)
    secret = portal_signing_secret(settings)
    try:
        service.delete_category(
            db,
            category_id,
            actor=admin_actor(user),
            ip_address=client_ip_from_request(request),
        )
    except service.TicketError as exc:
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(response, "Catégorie supprimée.", "success", secret)
    return response


# --- One ticket -------------------------------------------------------------------


@router.get(f"{_BASE}/{{ticket_id}}", responses=RESP_404)
def admin_ticket_detail(
    ticket_id: int,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    ticket = _ticket_or_404(db, ticket_id)
    rows_initial = service.messages_after(db, ticket.id, 0)
    other_tickets = [
        t
        for t in service.list_user_tickets(
            db,
            service.Requester(
                email=ticket.requester_email,
                keycloak_user_id=ticket.requester_keycloak_id,
            ),
        )
        if t.id != ticket.id
    ][:10]
    ctx = base_template_context(
        request,
        settings,
        APP_VERSION,
        ticket=ticket,
        chat_messages=[service.serialize_message(m) for m in rows_initial],
        other_tickets=other_tickets,
        statuses=TICKET_STATUSES,
        chat_endpoint=f"{_BASE}/{ticket.id}/messages",
        chat_self_kind="agent",
        agent_name=_agent_name(user),
        ticketing=settings_view(ensure_ticketing_settings(db)),
        **_labels(),
    )
    return render("admin/tickets/detail.html", **ctx)


@router.get(f"{_BASE}/{{ticket_id}}/messages", responses=RESP_404)
def admin_ticket_messages(
    ticket_id: int,
    after: int = 0,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    ticket = _ticket_or_404(db, ticket_id)
    rows = service.messages_after(db, ticket.id, after)
    return JSONResponse(
        {
            "messages": [service.serialize_message(m) for m in rows],
            "ticket": service.serialize_ticket_state(ticket, admin=True),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post(f"{_BASE}/{{ticket_id}}/messages", responses=RESP_403 | RESP_404)
def admin_ticket_post(
    ticket_id: int,
    request: Request,
    csrf_token: str = Form(""),
    body: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    _require_csrf(request, settings, csrf_token)
    ticket = _ticket_or_404(db, ticket_id)
    wants_json = "application/json" in (request.headers.get("accept") or "")
    try:
        msg = service.add_message(
            db,
            ticket,
            author_kind="agent",
            author_name=_agent_name(user),
            author_email=getattr(user, "email", None),
            body=body,
        )
    except service.TicketError as exc:
        if wants_json:
            return JSONResponse({"error": str(exc)}, status_code=400)
        response = RedirectResponse(url=f"{_BASE}/{ticket.id}", status_code=302)
        flash_redirect(response, str(exc), "error", portal_signing_secret(settings))
        return response
    if wants_json:
        return JSONResponse(
            {
                "message": service.serialize_message(msg),
                "ticket": service.serialize_ticket_state(ticket, admin=True),
            }
        )
    return RedirectResponse(url=f"{_BASE}/{ticket.id}#chat-end", status_code=302)


@router.post(f"{_BASE}/{{ticket_id}}/update", responses=RESP_403 | RESP_404)
def admin_ticket_update(
    ticket_id: int,
    request: Request,
    csrf_token: str = Form(""),
    status: str = Form(""),
    priority: str = Form(""),
    assignee: str | None = Form(None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user=Depends(require_admin),
):
    _require_csrf(request, settings, csrf_token)
    ticket = _ticket_or_404(db, ticket_id)
    response = RedirectResponse(url=f"{_BASE}/{ticket.id}", status_code=302)
    secret = portal_signing_secret(settings)
    actor = admin_actor(user)
    ip = client_ip_from_request(request)
    changed = False
    try:
        if priority:
            changed |= service.set_priority(db, ticket, priority, actor=actor, ip_address=ip)
        if assignee is not None:
            changed |= service.set_assignee(db, ticket, assignee, actor=actor, ip_address=ip)
        if status:
            changed |= service.change_status(
                db, ticket, status, actor=actor, actor_name=_agent_name(user), ip_address=ip
            )
    except service.TicketError as exc:
        db.rollback()
        flash_redirect(response, str(exc), "error", secret)
        return response
    flash_redirect(
        response,
        "Ticket mis à jour." if changed else "Aucune modification.",
        "success" if changed else "info",
        secret,
    )
    return response
