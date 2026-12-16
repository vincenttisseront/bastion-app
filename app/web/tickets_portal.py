"""End-user incident desk: /support (declare, follow, chat)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.request_client_ip import client_ip_from_request
from app.sso_settings import Settings, get_settings
from app.ticketing import service
from app.ticketing.settings_service import ticketing_enabled
from app.web.constants import APP_VERSION
from app.web.csrf import portal_signing_secret, verify_csrf_token
from app.web.flash import base_template_context, flash_redirect
from app.web.openapi_responses import RESP_403, RESP_404
from app.web.templates import render
from app.web.user_context import UserContext, is_portal_admin, require_user_enriched

router = APIRouter(tags=["support"], dependencies=[Depends(require_user_enriched)])

_SUPPORT = "/support"
_MSG_NOT_FOUND = "Ticket introuvable"


def _require_enabled(db: Session) -> None:
    if not ticketing_enabled(db):
        raise HTTPException(status_code=404, detail="Support indisponible")


def _require_csrf(request: Request, settings: Settings, csrf_token: str) -> None:
    if not verify_csrf_token(request, portal_signing_secret(settings), csrf_token):
        raise HTTPException(status_code=403, detail="Jeton CSRF invalide")  # NOSONAR


def _owned_ticket(db: Session, ticket_id: int, user: UserContext):
    ticket = service.get_ticket(db, ticket_id)
    if ticket is None or not service.user_owns_ticket(
        ticket, service.Requester.from_user(user)
    ):
        raise HTTPException(status_code=404, detail=_MSG_NOT_FOUND)
    return ticket


def _page_ctx(request: Request, db: Session, settings: Settings, user: UserContext, **extra):
    admin = is_portal_admin(user, db, settings)
    ctx = base_template_context(
        request,
        settings,
        APP_VERSION,
        hide_chrome=True,
        is_admin=admin,
        is_portal_admin=admin,
        portal_user=user,
        status_labels=service.STATUS_LABELS,
        status_tones=service.STATUS_TONES,
        priority_labels=service.PRIORITY_LABELS,
        priority_tones=service.PRIORITY_TONES,
        **extra,
    )
    ctx["is_admin"] = admin
    ctx["is_portal_admin"] = admin
    return ctx


def _accessible_apps(db: Session, user: UserContext) -> list[dict]:
    from app.rbac.effective_access_service import get_effective_apps_for_user

    try:
        entries = get_effective_apps_for_user(
            db,
            keycloak_user_id=user.keycloak_user_id,
            group_names=user.groups,
            realm_slug=user.realm_slug,
        )
    except Exception:  # noqa: BLE001 — the picker is optional
        return []
    out = [{"id": e.app.id, "name": e.app.label} for e in entries if e.app.label]
    out.sort(key=lambda a: a["name"].lower())
    return out


@router.get(_SUPPORT)
def support_home(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    _require_enabled(db)
    requester = service.Requester.from_user(user)
    tickets = service.list_user_tickets(db, requester)
    return render(
        "portal/support.html",
        **_page_ctx(
            request,
            db,
            settings,
            user,
            tickets=tickets,
            categories=service.list_categories(db, enabled_only=True),
            app_choices=_accessible_apps(db, user),
            priorities=service.PRIORITY_LABELS,
            open_count=sum(1 for t in tickets if t.status in service.OPEN_STATUSES),
        ),
    )


@router.post(_SUPPORT, responses=RESP_403)
def support_create(
    request: Request,
    csrf_token: str = Form(""),
    subject: str = Form(""),
    body: str = Form(""),
    category_id: str = Form(""),
    priority: str = Form(""),
    app_id: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    _require_enabled(db)
    _require_csrf(request, settings, csrf_token)
    secret = portal_signing_secret(settings)
    allowed_app_ids = {a["id"] for a in _accessible_apps(db, user)}
    chosen_app = int(app_id) if app_id.isdigit() else None
    if chosen_app not in allowed_app_ids:
        chosen_app = None
    try:
        ticket = service.create_ticket(
            db,
            service.Requester.from_user(user),
            subject=subject,
            body=body,
            category_id=int(category_id) if category_id.isdigit() else None,
            priority=priority or None,
            app_id=chosen_app,
            ip_address=client_ip_from_request(request),
        )
    except service.TicketError as exc:
        response = RedirectResponse(url=f"{_SUPPORT}#new-ticket", status_code=302)
        flash_redirect(response, str(exc), "error", secret)
        return response
    response = RedirectResponse(url=f"{_SUPPORT}/{ticket.id}", status_code=302)
    flash_redirect(
        response,
        f"Incident {ticket.reference} enregistré — le support vous répondra ici.",
        "success",
        secret,
    )
    return response


@router.get(_SUPPORT + "/{ticket_id}", responses=RESP_404)
def support_ticket(
    ticket_id: int,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    _require_enabled(db)
    ticket = _owned_ticket(db, ticket_id, user)
    rows_initial = service.messages_after(db, ticket.id, 0)
    return render(
        "portal/support_ticket.html",
        **_page_ctx(
            request,
            db,
            settings,
            user,
            ticket=ticket,
            chat_messages=[service.serialize_message(m) for m in rows_initial],
            chat_endpoint=f"{_SUPPORT}/{ticket.id}/messages",
            chat_self_kind="requester",
        ),
    )


@router.get(_SUPPORT + "/{ticket_id}/messages", responses=RESP_404)
def support_ticket_messages(
    ticket_id: int,
    after: int = 0,
    db: Session = Depends(get_db),
    user: UserContext = Depends(require_user_enriched),
):
    """Chat polling: messages newer than ``after`` + current ticket state."""
    _require_enabled(db)
    ticket = _owned_ticket(db, ticket_id, user)
    rows = service.messages_after(db, ticket.id, after)
    return JSONResponse(
        {
            "messages": [service.serialize_message(m) for m in rows],
            "ticket": service.serialize_ticket_state(ticket),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post(_SUPPORT + "/{ticket_id}/messages", responses=RESP_403 | RESP_404)
def support_ticket_post(
    ticket_id: int,
    request: Request,
    csrf_token: str = Form(""),
    body: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    """Post a chat line. JSON for fetch() callers, redirect for plain forms."""
    _require_enabled(db)
    _require_csrf(request, settings, csrf_token)
    ticket = _owned_ticket(db, ticket_id, user)
    requester = service.Requester.from_user(user)
    wants_json = "application/json" in (request.headers.get("accept") or "")
    try:
        msg = service.add_message(
            db,
            ticket,
            author_kind="requester",
            author_name=requester.name,
            author_email=requester.email,
            body=body,
        )
    except service.TicketError as exc:
        if wants_json:
            return JSONResponse({"error": str(exc)}, status_code=400)
        response = RedirectResponse(url=f"{_SUPPORT}/{ticket.id}", status_code=302)
        flash_redirect(response, str(exc), "error", portal_signing_secret(settings))
        return response
    if wants_json:
        return JSONResponse(
            {
                "message": service.serialize_message(msg),
                "ticket": service.serialize_ticket_state(ticket),
            }
        )
    return RedirectResponse(url=f"{_SUPPORT}/{ticket.id}#chat-end", status_code=302)


@router.post(_SUPPORT + "/{ticket_id}/status", responses=RESP_403 | RESP_404)
def support_ticket_status(
    ticket_id: int,
    request: Request,
    csrf_token: str = Form(""),
    action: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: UserContext = Depends(require_user_enriched),
):
    """Requester side: mark solved / close / reopen their own ticket."""
    _require_enabled(db)
    _require_csrf(request, settings, csrf_token)
    ticket = _owned_ticket(db, ticket_id, user)
    secret = portal_signing_secret(settings)
    response = RedirectResponse(url=f"{_SUPPORT}/{ticket.id}", status_code=302)
    transitions = {
        "resolve": ({"open", "in_progress", "waiting_user"}, "resolved", "Ticket marqué comme résolu."),
        "close": ({"open", "in_progress", "waiting_user", "resolved"}, "closed", "Ticket fermé."),
        "reopen": ({"resolved"}, "open", "Ticket rouvert."),
    }
    rule = transitions.get(action)
    if rule is None or ticket.status not in rule[0]:
        flash_redirect(response, "Action impossible sur ce ticket.", "error", secret)
        return response
    requester = service.Requester.from_user(user)
    service.change_status(
        db,
        ticket,
        rule[1],
        actor=requester.email,
        actor_name=requester.name,
        ip_address=client_ip_from_request(request),
        by_requester=True,
    )
    flash_redirect(response, rule[2], "success", secret)
    return response
