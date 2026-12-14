"""Ticket lifecycle: creation, chat messages, status / priority / assignee."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.orm import Session, joinedload

from app.audit import log_action
from app.models import (
    TICKET_PRIORITIES,
    TICKET_STATUSES,
    App,
    Ticket,
    TicketCategory,
    TicketMessage,
    utcnow,
)
from app.ticketing.settings_service import (
    TicketingSettingsError,
    normalize_recipients,
    validate_channel_id,
    validate_priority,
)

logger = logging.getLogger(__name__)

MAX_SUBJECT_LEN = 200
MAX_BODY_LEN = 5000
MAX_OPEN_TICKETS_PER_USER = 20
PAGE_SIZE = 50

OPEN_STATUSES = ("open", "in_progress", "waiting_user")
ACTIVE_STATUSES = (*OPEN_STATUSES, "resolved")

STATUS_LABELS = {
    "open": "Nouveau",
    "in_progress": "En cours",
    "waiting_user": "En attente de votre réponse",
    "resolved": "Résolu",
    "closed": "Fermé",
}
ADMIN_STATUS_LABELS = {**STATUS_LABELS, "waiting_user": "En attente utilisateur"}
PRIORITY_LABELS = {
    "low": "Basse",
    "normal": "Normale",
    "high": "Haute",
    "critical": "Critique",
}
STATUS_TONES = {
    "open": "info",
    "in_progress": "warn",
    "waiting_user": "warn",
    "resolved": "ok",
    "closed": "muted",
}
PRIORITY_TONES = {"low": "muted", "normal": "info", "high": "warn", "critical": "danger"}


class TicketError(ValueError):
    pass


@dataclass(frozen=True)
class Requester:
    """Who opens / reads a ticket on the portal side."""

    email: str
    username: str | None = None
    name: str | None = None
    keycloak_user_id: str | None = None

    @classmethod
    def from_user(cls, user: Any) -> Requester:
        email = (getattr(user, "email", None) or "").strip().lower()
        username = (getattr(user, "username", None) or "").strip() or None
        if not email:
            # Accounts without e-mail still need a stable owner key.
            email = (username or "").lower()
        return cls(
            email=email,
            username=username,
            name=(getattr(user, "display_name", None) or username or email),
            keycloak_user_id=getattr(user, "keycloak_user_id", None) or None,
        )


# --- Categories ---------------------------------------------------------------


def list_categories(db: Session, *, enabled_only: bool = False) -> list[TicketCategory]:
    q = db.query(TicketCategory)
    if enabled_only:
        q = q.filter(TicketCategory.enabled.is_(True))
    return q.order_by(TicketCategory.sort_order, TicketCategory.name).all()


def save_category(
    db: Session,
    *,
    actor: str,
    ip_address: str | None,
    category_id: int | None,
    name: str,
    description: str = "",
    recipients: str = "",
    slack_channel_id: str = "",
    default_priority: str = "normal",
    enabled: bool = True,
    sort_order: int = 0,
) -> TicketCategory:
    clean_name = (name or "").strip()
    if not clean_name:
        raise TicketError("Nom de catégorie requis.")
    if len(clean_name) > 120:
        raise TicketError("Nom de catégorie trop long (120 caractères max).")
    try:
        clean_recipients = normalize_recipients(recipients)
        channel = validate_channel_id(slack_channel_id)
        priority = validate_priority(default_priority)
    except TicketingSettingsError as exc:
        raise TicketError(str(exc)) from exc

    dup = (
        db.query(TicketCategory)
        .filter(func.lower(TicketCategory.name) == clean_name.lower())
        .first()
    )
    if dup is not None and dup.id != category_id:
        raise TicketError("Une catégorie porte déjà ce nom.")

    if category_id:
        cat = db.get(TicketCategory, category_id)
        if cat is None:
            raise TicketError("Catégorie introuvable.")
    else:
        cat = TicketCategory()
        db.add(cat)
    cat.name = clean_name
    cat.description = (description or "").strip()[:1000] or None
    cat.recipients = clean_recipients
    cat.slack_channel_id = channel
    cat.default_priority = priority
    cat.enabled = bool(enabled)
    cat.sort_order = int(sort_order or 0)
    db.commit()
    log_action(
        db,
        actor=actor,
        action="ticket.category_saved",
        target=f"ticket_category:{cat.id}",
        details={"name": cat.name, "enabled": cat.enabled, "created": not category_id},
        ip_address=ip_address,
    )
    return cat


def delete_category(
    db: Session, category_id: int, *, actor: str, ip_address: str | None
) -> None:
    cat = db.get(TicketCategory, category_id)
    if cat is None:
        raise TicketError("Catégorie introuvable.")
    name = cat.name
    # Keep historical tickets: detach them instead of cascading.
    db.query(Ticket).filter(Ticket.category_id == category_id).update(
        {Ticket.category_id: None}, synchronize_session=False
    )
    db.delete(cat)
    db.commit()
    log_action(
        db,
        actor=actor,
        action="ticket.category_deleted",
        target=f"ticket_category:{category_id}",
        details={"name": name},
        ip_address=ip_address,
    )


# --- Access helpers -------------------------------------------------------------


def user_owns_ticket(ticket: Ticket, requester: Requester) -> bool:
    if (
        requester.keycloak_user_id
        and ticket.requester_keycloak_id
        and ticket.requester_keycloak_id == requester.keycloak_user_id
    ):
        return True
    return bool(requester.email) and (ticket.requester_email or "").lower() == requester.email


def _owner_filter(requester: Requester):
    clauses = [func.lower(Ticket.requester_email) == requester.email]
    if requester.keycloak_user_id:
        clauses.append(Ticket.requester_keycloak_id == requester.keycloak_user_id)
    return or_(*clauses)


def list_user_tickets(db: Session, requester: Requester) -> list[Ticket]:
    if not requester.email:
        return []
    return (
        db.query(Ticket)
        .options(joinedload(Ticket.category))
        .filter(_owner_filter(requester))
        .order_by(Ticket.last_message_at.desc(), Ticket.id.desc())
        .limit(200)
        .all()
    )


def get_ticket(db: Session, ticket_id: int) -> Ticket | None:
    return (
        db.query(Ticket)
        .options(joinedload(Ticket.category), joinedload(Ticket.app))
        .filter(Ticket.id == ticket_id)
        .first()
    )


def list_tickets(
    db: Session,
    *,
    status: str = "active",
    category_id: int | None = None,
    query: str = "",
    page: int = 1,
) -> tuple[list[Ticket], int]:
    q = db.query(Ticket).options(joinedload(Ticket.category))
    if status == "active":
        q = q.filter(Ticket.status.in_(OPEN_STATUSES))
    elif status in TICKET_STATUSES:
        q = q.filter(Ticket.status == status)
    if category_id:
        q = q.filter(Ticket.category_id == category_id)
    needle = (query or "").strip()
    if needle:
        from app.sql_like import contains_pattern

        pat = contains_pattern(needle)
        conds = [
            Ticket.subject.ilike(pat, escape="\\"),
            Ticket.requester_email.ilike(pat, escape="\\"),
            Ticket.requester_name.ilike(pat, escape="\\"),
        ]
        digits = needle.upper().removeprefix("INC-").lstrip("#").lstrip("0")
        if digits.isdigit():
            conds.append(Ticket.id == int(digits))
        q = q.filter(or_(*conds))
    total = q.count()
    page = max(1, int(page or 1))
    rows = (
        q.order_by(Ticket.last_message_at.desc(), Ticket.id.desc())
        .offset((page - 1) * PAGE_SIZE)
        .limit(PAGE_SIZE)
        .all()
    )
    return rows, total


def status_counts(db: Session) -> dict[str, int]:
    rows = db.query(Ticket.status, func.count(Ticket.id)).group_by(Ticket.status).all()
    out = {s: 0 for s in TICKET_STATUSES}
    out.update({status: int(n) for status, n in rows})
    out["active"] = sum(out[s] for s in OPEN_STATUSES)
    return out


def open_ticket_count(db: Session) -> int:
    """Tickets an agent still has to act on (new + user replied)."""
    return int(
        db.query(func.count(Ticket.id))
        .filter(Ticket.status.in_(("open", "in_progress")))
        .scalar()
        or 0
    )


def messages_after(db: Session, ticket_id: int, after_id: int = 0) -> list[TicketMessage]:
    return (
        db.query(TicketMessage)
        .filter(TicketMessage.ticket_id == ticket_id, TicketMessage.id > int(after_id or 0))
        .order_by(TicketMessage.id)
        .limit(500)
        .all()
    )


def serialize_message(msg: TicketMessage) -> dict[str, Any]:
    created = msg.created_at
    return {
        "id": msg.id,
        "kind": msg.author_kind,
        "author": msg.author_name or msg.author_email or "",
        "body": msg.body,
        "created_at": created.isoformat() if created else None,
        "time": created.strftime("%d/%m %H:%M") if created else "",
    }


def serialize_ticket_state(ticket: Ticket, *, admin: bool = False) -> dict[str, Any]:
    labels = ADMIN_STATUS_LABELS if admin else STATUS_LABELS
    return {
        "id": ticket.id,
        "reference": ticket.reference,
        "status": ticket.status,
        "status_label": labels.get(ticket.status, ticket.status),
        "priority": ticket.priority,
        "can_post": ticket.status != "closed",
    }


# --- Mutations ----------------------------------------------------------------


def _clean_body(body: str) -> str:
    text = (body or "").replace("\r\n", "\n").strip()
    if not text:
        raise TicketError("Message vide.")
    if len(text) > MAX_BODY_LEN:
        raise TicketError(f"Message trop long ({MAX_BODY_LEN} caractères max).")
    return text


def create_ticket(
    db: Session,
    requester: Requester,
    *,
    subject: str,
    body: str,
    category_id: int | None = None,
    priority: str | None = None,
    app_id: int | None = None,
    ip_address: str | None = None,
    notify: bool = True,
) -> Ticket:
    if not requester.email:
        raise TicketError("Identité utilisateur inconnue : impossible d'ouvrir un ticket.")
    clean_subject = " ".join((subject or "").split())
    if not clean_subject:
        raise TicketError("Objet requis.")
    if len(clean_subject) > MAX_SUBJECT_LEN:
        raise TicketError(f"Objet trop long ({MAX_SUBJECT_LEN} caractères max).")
    text = _clean_body(body)

    open_count = (
        db.query(func.count(Ticket.id))
        .filter(_owner_filter(requester), Ticket.status.in_(OPEN_STATUSES))
        .scalar()
        or 0
    )
    if open_count >= MAX_OPEN_TICKETS_PER_USER:
        raise TicketError(
            "Trop de tickets ouverts : complétez ou fermez les tickets existants."
        )

    category = None
    if category_id:
        category = db.get(TicketCategory, category_id)
        if category is None or not category.enabled:
            raise TicketError("Catégorie inconnue.")
    app = db.get(App, app_id) if app_id else None

    if priority:
        prio = priority.strip().lower()
        if prio not in TICKET_PRIORITIES:
            raise TicketError("Priorité inconnue.")
    else:
        prio = category.default_priority if category else "normal"

    now = utcnow()
    ticket = Ticket(
        category_id=category.id if category else None,
        app_id=app.id if app else None,
        subject=clean_subject,
        status="open",
        priority=prio,
        requester_email=requester.email,
        requester_username=requester.username,
        requester_name=requester.name,
        requester_keycloak_id=requester.keycloak_user_id,
        created_at=now,
        last_message_at=now,
    )
    db.add(ticket)
    db.flush()
    db.add(
        TicketMessage(
            ticket_id=ticket.id,
            author_kind="requester",
            author_name=requester.name,
            author_email=requester.email,
            body=text,
            created_at=now,
        )
    )
    db.commit()
    db.refresh(ticket)
    log_action(
        db,
        actor=requester.email,
        action="ticket.created",
        target=f"ticket:{ticket.id}",
        details={
            "reference": ticket.reference,
            "category": category.name if category else None,
            "priority": prio,
            "app": app.slug if app else None,
        },
        ip_address=ip_address,
    )
    if notify:
        from app.ticketing import notify as notifier

        notifier.ticket_created(db, ticket)
    return ticket


def add_message(
    db: Session,
    ticket: Ticket,
    *,
    author_kind: str,
    author_name: str | None,
    author_email: str | None = None,
    body: str,
    slack_ts: str | None = None,
    notify: bool = True,
) -> TicketMessage | None:
    """Append a chat line. Returns None for an already-imported Slack message."""
    if author_kind not in ("requester", "agent", "slack", "system"):
        raise TicketError("Auteur inconnu.")
    if ticket.status == "closed" and author_kind != "system":
        raise TicketError("Ticket fermé : rouvrez une nouvelle demande si besoin.")
    text = _clean_body(body)
    if slack_ts:
        exists = (
            db.query(TicketMessage.id)
            .filter(TicketMessage.ticket_id == ticket.id, TicketMessage.slack_ts == slack_ts)
            .first()
        )
        if exists:
            return None
    now = utcnow()
    msg = TicketMessage(
        ticket_id=ticket.id,
        author_kind=author_kind,
        author_name=author_name,
        author_email=author_email,
        body=text,
        slack_ts=slack_ts,
        created_at=now,
    )
    db.add(msg)
    ticket.last_message_at = now
    old_status = ticket.status
    # A requester answer puts the ball back in the agents' court; an agent
    # answer on a fresh ticket means someone is on it.
    if author_kind == "requester" and ticket.status in ("waiting_user", "resolved"):
        ticket.status = "open" if ticket.status == "resolved" else "in_progress"
        ticket.resolved_at = None
    elif author_kind in ("agent", "slack") and ticket.status == "open":
        ticket.status = "in_progress"
    db.commit()
    db.refresh(msg)
    if notify:
        from app.ticketing import notify as notifier

        notifier.message_added(db, ticket, msg)
        if ticket.status != old_status and author_kind == "requester":
            notifier.slack_only_status(db, ticket, old_status)
    return msg


def change_status(
    db: Session,
    ticket: Ticket,
    status: str,
    *,
    actor: str,
    actor_name: str | None = None,
    ip_address: str | None = None,
    notify: bool = True,
    by_requester: bool = False,
) -> bool:
    new = (status or "").strip()
    if new not in TICKET_STATUSES:
        raise TicketError("Statut inconnu.")
    old = ticket.status
    if new == old:
        return False
    now = utcnow()
    ticket.status = new
    if new == "resolved":
        ticket.resolved_at = now
    elif new in OPEN_STATUSES:
        ticket.resolved_at = None
    ticket.closed_at = now if new == "closed" else None
    label = ADMIN_STATUS_LABELS.get(new, new)
    db.add(
        TicketMessage(
            ticket_id=ticket.id,
            author_kind="system",
            author_name=actor_name or actor,
            body=f"Statut : {ADMIN_STATUS_LABELS.get(old, old)} → {label}",
            created_at=now,
        )
    )
    ticket.last_message_at = now
    db.commit()
    log_action(
        db,
        actor=actor,
        action="ticket.status_changed",
        target=f"ticket:{ticket.id}",
        details={"from": old, "to": new},
        ip_address=ip_address,
    )
    if notify:
        from app.ticketing import notify as notifier

        notifier.status_changed(
            db, ticket, old, actor_name or actor, by_requester=by_requester
        )
    return True


def set_priority(
    db: Session, ticket: Ticket, priority: str, *, actor: str, ip_address: str | None = None
) -> bool:
    prio = (priority or "").strip().lower()
    if prio not in TICKET_PRIORITIES:
        raise TicketError("Priorité inconnue.")
    if prio == ticket.priority:
        return False
    old = ticket.priority
    ticket.priority = prio
    db.commit()
    log_action(
        db,
        actor=actor,
        action="ticket.priority_changed",
        target=f"ticket:{ticket.id}",
        details={"from": old, "to": prio},
        ip_address=ip_address,
    )
    return True


def set_assignee(
    db: Session, ticket: Ticket, assignee: str, *, actor: str, ip_address: str | None = None
) -> bool:
    value = (assignee or "").strip()[:200] or None
    if value == ticket.assignee:
        return False
    old = ticket.assignee
    ticket.assignee = value
    db.commit()
    log_action(
        db,
        actor=actor,
        action="ticket.assigned",
        target=f"ticket:{ticket.id}",
        details={"from": old, "to": value},
        ip_address=ip_address,
    )
    return True
