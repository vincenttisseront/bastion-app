"""Who hears about what: e-mails (outbox) and Slack (slack outbox).

Never raises: a notification failure must not fail the user's action.
Chat-line e-mails are throttled per ticket and audience so a lively
conversation does not turn into a mail storm; status changes always go out.
"""

from __future__ import annotations

import logging
import threading
import time

from sqlalchemy.orm import Session

from app.models import Ticket, TicketMessage

logger = logging.getLogger(__name__)

CHAT_MAIL_THROTTLE_SEC = 600.0
_throttle_lock = threading.Lock()
_last_chat_mail: dict[tuple[int, str], float] = {}


def reset_for_tests() -> None:
    with _throttle_lock:
        _last_chat_mail.clear()


def _chat_mail_allowed(ticket_id: int, audience: str) -> bool:
    now = time.monotonic()
    key = (ticket_id, audience)
    with _throttle_lock:
        last = _last_chat_mail.get(key)
        if last is not None and now - last < CHAT_MAIL_THROTTLE_SEC:
            return False
        _last_chat_mail[key] = now
        if len(_last_chat_mail) > 5000:
            cutoff = now - CHAT_MAIL_THROTTLE_SEC
            for k in [k for k, ts in _last_chat_mail.items() if ts < cutoff]:
                _last_chat_mail.pop(k, None)
    return True


def _portal_url(path: str) -> str:
    from app.sso_settings import get_settings

    domain = (getattr(get_settings(), "portal_domain", None) or "").strip()
    return f"https://{domain}{path}" if domain else path


def agent_recipients(db: Session, ticket: Ticket) -> list[str]:
    from app.ticketing.settings_service import (
        TicketingSettingsError,
        ensure_ticketing_settings,
        parse_recipients,
    )

    row = ensure_ticketing_settings(db)
    out: list[str] = []
    try:
        out.extend(parse_recipients(row.default_recipients))
        if ticket.category is not None:
            out.extend(parse_recipients(ticket.category.recipients))
    except TicketingSettingsError:
        logger.warning("ticketing: invalid stored recipients ignored")
    assignee = (ticket.assignee or "").strip().lower()
    if "@" in assignee:
        out.append(assignee)
    seen: set[str] = set()
    return [a for a in out if not (a in seen or seen.add(a))]


def _requester_mail_on(db: Session) -> bool:
    from app.ticketing.settings_service import ensure_ticketing_settings

    return bool(ensure_ticketing_settings(db).notify_requester)


def _send(to: list[str] | str, subject: str, body: str) -> None:
    from app.mail.outbox import enqueue_mail

    for addr in [to] if isinstance(to, str) else to:
        if addr and "@" in addr:
            enqueue_mail(to_email=addr, subject=subject, body_text=body)


def _slack(ticket_id: int, kind: str, **kwargs) -> None:
    from app.ticketing.slack import enqueue_ticket_event

    enqueue_ticket_event(ticket_id, kind, **kwargs)


def _meta_lines(ticket: Ticket) -> list[str]:
    from app.ticketing.service import PRIORITY_LABELS

    lines = [
        f"Référence : {ticket.reference}",
        f"Demandeur : {ticket.requester_name or ticket.requester_email} <{ticket.requester_email}>",
        f"Priorité : {PRIORITY_LABELS.get(ticket.priority, ticket.priority)}",
    ]
    if ticket.category is not None:
        lines.append(f"Catégorie : {ticket.category.name}")
    if ticket.app is not None:
        lines.append(f"Application : {ticket.app.label}")
    return lines


def ticket_created(db: Session, ticket: Ticket) -> None:
    try:
        first = (
            db.query(TicketMessage)
            .filter(TicketMessage.ticket_id == ticket.id)
            .order_by(TicketMessage.id)
            .first()
        )
        body = "\n".join(
            [
                "Un nouvel incident a été déclaré sur le bastion.",
                "",
                *_meta_lines(ticket),
                "",
                first.body if first else "",
                "",
                f"Traiter le ticket : {_portal_url(f'/admin/tickets/{ticket.id}')}",
            ]
        )
        _send(
            agent_recipients(db, ticket),
            f"[{ticket.reference}] Nouvel incident — {ticket.subject}",
            body,
        )
        if _requester_mail_on(db):
            _send(
                ticket.requester_email,
                f"[{ticket.reference}] Incident enregistré — {ticket.subject}",
                "\n".join(
                    [
                        "Bonjour,",
                        "",
                        f"Votre incident « {ticket.subject} » a bien été enregistré "
                        f"sous la référence {ticket.reference}.",
                        "Le support vous répondra directement dans le ticket.",
                        "",
                        f"Suivre le ticket : {_portal_url(f'/support/{ticket.id}')}",
                    ]
                ),
            )
        _slack(ticket.id, "created")
    except Exception:  # noqa: BLE001
        logger.exception("ticket_created notification failed ticket=%s", ticket.id)


def message_added(db: Session, ticket: Ticket, msg: TicketMessage) -> None:
    try:
        if msg.author_kind == "requester":
            if _chat_mail_allowed(ticket.id, "agents"):
                _send(
                    agent_recipients(db, ticket),
                    f"[{ticket.reference}] Nouveau message — {ticket.subject}",
                    "\n".join(
                        [
                            f"{msg.author_name or ticket.requester_email} a écrit :",
                            "",
                            msg.body,
                            "",
                            f"Répondre : {_portal_url(f'/admin/tickets/{ticket.id}')}",
                        ]
                    ),
                )
            _slack(ticket.id, "message", message_id=msg.id)
        elif msg.author_kind in ("agent", "slack"):
            if _requester_mail_on(db) and _chat_mail_allowed(ticket.id, "requester"):
                _send(
                    ticket.requester_email,
                    f"[{ticket.reference}] Réponse du support — {ticket.subject}",
                    "\n".join(
                        [
                            "Bonjour,",
                            "",
                            "Le support a répondu à votre incident :",
                            "",
                            msg.body,
                            "",
                            f"Répondre : {_portal_url(f'/support/{ticket.id}')}",
                        ]
                    ),
                )
            if msg.author_kind == "agent":
                _slack(ticket.id, "message", message_id=msg.id)
    except Exception:  # noqa: BLE001
        logger.exception("message notification failed ticket=%s", ticket.id)


def status_changed(
    db: Session,
    ticket: Ticket,
    old_status: str,
    actor_name: str,
    *,
    by_requester: bool = False,
) -> None:
    from app.ticketing.service import STATUS_LABELS

    try:
        label = STATUS_LABELS.get(ticket.status, ticket.status)
        if by_requester:
            _send(
                agent_recipients(db, ticket),
                f"[{ticket.reference}] {label} par le demandeur — {ticket.subject}",
                "\n".join(
                    [
                        f"{actor_name} a passé l'incident {ticket.reference} au statut : {label}.",
                        "",
                        f"Voir le ticket : {_portal_url(f'/admin/tickets/{ticket.id}')}",
                    ]
                ),
            )
        elif _requester_mail_on(db):
            _send(
                ticket.requester_email,
                f"[{ticket.reference}] {label} — {ticket.subject}",
                "\n".join(
                    [
                        "Bonjour,",
                        "",
                        f"Le statut de votre incident {ticket.reference} est passé à : {label}.",
                        "",
                        f"Voir le ticket : {_portal_url(f'/support/{ticket.id}')}",
                    ]
                ),
            )
        _slack(ticket.id, "status", old_status=old_status)
    except Exception:  # noqa: BLE001
        logger.exception("status notification failed ticket=%s", ticket.id)


def slack_only_status(db: Session, ticket: Ticket, old_status: str) -> None:
    """Automatic transition (requester answered): agents only need the Slack line."""
    try:
        _slack(ticket.id, "status", old_status=old_status)
    except Exception:  # noqa: BLE001
        logger.exception("slack status notification failed ticket=%s", ticket.id)
