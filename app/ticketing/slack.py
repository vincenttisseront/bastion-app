"""Slack link for the incident desk (works on a free workspace).

Two modes, chosen in /admin/tickets/settings:

* ``webhook`` — Incoming Webhook: one-way notifications into one channel.
* ``bot``     — Slack app with a bot token: one thread per ticket
  (``chat.postMessage``); replies typed in that thread come back through the
  Events API (``/api/integrations/slack/events``, HMAC-signed) and land in the
  ticket chat. A few ``!commands`` in the thread change the status.

Outbound calls never run on a request path: a single worker thread drains a
FIFO queue (keeps parent message → replies ordering), like the mail outbox.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app import re_safe
from app.models import Ticket, TicketingSettings, TicketMessage

logger = logging.getLogger(__name__)

SLACK_API = "https://slack.com/api"
HTTP_TIMEOUT = 10.0
MAX_SIGNATURE_AGE_SEC = 300
MAX_QUEUED = 200
_SLACK_TEXT_LIMIT = 3500

# Thread commands understood from Slack (lower-cased, accents tolerated).
SLACK_COMMANDS = {
    "!encours": "in_progress",
    "!attente": "waiting_user",
    "!resolu": "resolved",
    "!résolu": "resolved",
    "!ferme": "closed",
    "!fermé": "closed",
}


class SlackError(RuntimeError):
    pass


# --- Transport (overridable in tests) -----------------------------------------


def _http_post(url: str, *, json: dict, headers: dict | None = None) -> httpx.Response:
    return httpx.post(url, json=json, headers=headers or {}, timeout=HTTP_TIMEOUT)


def _http_get(url: str, *, params: dict, headers: dict | None = None) -> httpx.Response:
    return httpx.get(url, params=params, headers=headers or {}, timeout=HTTP_TIMEOUT)


def post_webhook(webhook_url: str, text: str) -> None:
    resp = _http_post(webhook_url, json={"text": text, "unfurl_links": False})
    if resp.status_code != 200:
        raise SlackError(f"webhook HTTP {resp.status_code}: {resp.text[:200]}")


def api_call(token: str, method: str, payload: dict[str, Any]) -> dict[str, Any]:
    resp = _http_post(
        f"{SLACK_API}/{method}",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    try:
        data = resp.json()
    except ValueError as exc:
        raise SlackError(f"{method}: HTTP {resp.status_code}") from exc
    if not data.get("ok"):
        raise SlackError(f"{method}: {data.get('error') or 'unknown_error'}")
    return data


# --- Formatting -----------------------------------------------------------------


def escape(text: str | None) -> str:
    """Slack mrkdwn control characters (``& < >``) — user text must not ping @channel."""
    return (text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _truncate(text: str, limit: int = 1500) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _quote(text: str) -> str:
    return "\n".join(f"> {line}" if line else ">" for line in escape(text).splitlines())


_LINK_RE = re_safe.compile(r"<(https?://[^|>]+)\|([^>]+)>")
_BARE_LINK_RE = re_safe.compile(r"<(https?://[^|>]+)>")
_MENTION_RE = re_safe.compile(r"<[@#!]([^|>]+)(?:\|([^>]+))?>")


def slack_text_to_plain(text: str | None) -> str:
    """Slack mrkdwn → readable plain text for the portal chat."""
    out = text or ""
    out = _LINK_RE.sub(lambda m: f"{m.group(2)} ({m.group(1)})", out)
    out = _BARE_LINK_RE.sub(lambda m: m.group(1), out)
    out = _MENTION_RE.sub(lambda m: "@" + (m.group(2) or m.group(1)), out)
    return out.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").strip()


def _portal_link(path: str) -> str:
    from app.sso_settings import get_settings

    domain = (getattr(get_settings(), "portal_domain", None) or "").strip()
    return f"https://{domain}{path}" if domain and domain != "localhost" else ""


def ticket_summary_text(ticket: Ticket, first_message: str | None) -> str:
    from app.ticketing.service import PRIORITY_LABELS

    icon = {"critical": ":rotating_light:", "high": ":warning:"}.get(ticket.priority, ":ticket:")
    lines = [
        f"{icon} *{ticket.reference}* — {escape(ticket.subject)}",
        f"*Demandeur* : {escape(ticket.requester_name or ticket.requester_email)}"
        f" ({escape(ticket.requester_email)})",
    ]
    meta = [f"*Priorité* : {PRIORITY_LABELS.get(ticket.priority, ticket.priority)}"]
    if ticket.category is not None:
        meta.insert(0, f"*Catégorie* : {escape(ticket.category.name)}")
    if ticket.app is not None:
        meta.append(f"*Application* : {escape(ticket.app.label)}")
    lines.append(" · ".join(meta))
    if first_message:
        lines.append(_quote(_truncate(first_message)))
    link = _portal_link(f"/admin/tickets/{ticket.id}")
    if link:
        lines.append(f"<{link}|Ouvrir dans le bastion>")
    return "\n".join(lines)


def _message_text(ticket: Ticket, msg: TicketMessage, *, threaded: bool) -> str:
    who = escape(msg.author_name or msg.author_email or "?")
    role = "demandeur" if msg.author_kind == "requester" else "support (portail)"
    head = f"*{who}* ({role})"
    if not threaded:
        head = f"*{ticket.reference}* — {escape(ticket.subject)}\n{head}"
    return f"{head}\n{_quote(_truncate(msg.body, _SLACK_TEXT_LIMIT))}"


def _status_text(ticket: Ticket, old: str | None, *, threaded: bool) -> str:
    from app.ticketing.service import ADMIN_STATUS_LABELS

    new_label = ADMIN_STATUS_LABELS.get(ticket.status, ticket.status)
    text = f":arrows_counterclockwise: Statut : {ADMIN_STATUS_LABELS.get(old or '', old or '?')} → *{new_label}*"
    if not threaded:
        text = f"*{ticket.reference}* — {escape(ticket.subject)}\n{text}"
    return text


# --- Delivery -------------------------------------------------------------------


def _channel_for(row: TicketingSettings, ticket: Ticket) -> str | None:
    if ticket.slack_channel_id:
        return ticket.slack_channel_id
    if ticket.category is not None and ticket.category.slack_channel_id:
        return ticket.category.slack_channel_id
    return row.slack_channel_id


def _first_message(db: Session, ticket: Ticket) -> str | None:
    msg = (
        db.query(TicketMessage)
        .filter(TicketMessage.ticket_id == ticket.id, TicketMessage.author_kind == "requester")
        .order_by(TicketMessage.id)
        .first()
    )
    return msg.body if msg else None


def deliver(
    db: Session,
    row: TicketingSettings,
    app_settings: Any,
    ticket: Ticket,
    kind: str,
    *,
    message: TicketMessage | None = None,
    old_status: str | None = None,
) -> None:
    """Push one ticket event to Slack (raises SlackError)."""
    from app.ticketing.settings_service import slack_secrets

    secrets = slack_secrets(row, app_settings)
    mode = row.slack_mode or "off"
    if mode == "webhook":
        url = secrets["webhook_url"]
        if not url:
            raise SlackError("webhook URL missing")
        if kind == "created":
            text = ticket_summary_text(ticket, _first_message(db, ticket))
        elif kind == "message" and message is not None:
            text = _message_text(ticket, message, threaded=False)
        else:
            text = _status_text(ticket, old_status, threaded=False)
        post_webhook(url, text)
        return
    if mode != "bot":
        return
    token = secrets["bot_token"]
    if not token:
        raise SlackError("bot token missing")
    if not ticket.slack_thread_ts:
        channel = _channel_for(row, ticket)
        if not channel:
            raise SlackError("no Slack channel configured")
        data = api_call(
            token,
            "chat.postMessage",
            {
                "channel": channel,
                "text": ticket_summary_text(ticket, _first_message(db, ticket))
                + "\n_Répondez dans ce fil : vos messages sont transmis au demandeur. "
                "Commandes : `!encours` `!attente` `!resolu` `!ferme`._",
                "unfurl_links": False,
            },
        )
        ticket.slack_channel_id = data.get("channel") or channel
        ticket.slack_thread_ts = data.get("ts")
        db.commit()
        if kind == "created":
            return
    if kind == "created":
        return
    if kind == "message" and message is not None:
        text = _message_text(ticket, message, threaded=True)
    else:
        text = _status_text(ticket, old_status, threaded=True)
    api_call(
        token,
        "chat.postMessage",
        {
            "channel": ticket.slack_channel_id,
            "thread_ts": ticket.slack_thread_ts,
            "text": text,
            "unfurl_links": False,
        },
    )


def _run_event(
    ticket_id: int, kind: str, message_id: int | None, old_status: str | None
) -> None:
    from app.database import SessionLocal
    from app.sso_settings import get_settings
    from app.ticketing.settings_service import ensure_ticketing_settings
    from app.ticketing.service import get_ticket

    db = SessionLocal()
    try:
        row = ensure_ticketing_settings(db)
        if not row.enabled or (row.slack_mode or "off") == "off":
            return
        ticket = get_ticket(db, ticket_id)
        if ticket is None:
            return
        message = db.get(TicketMessage, message_id) if message_id else None
        try:
            deliver(
                db, row, get_settings(), ticket, kind, message=message, old_status=old_status
            )
        except (SlackError, httpx.HTTPError) as exc:
            logger.warning("slack delivery failed ticket=%s kind=%s: %s", ticket_id, kind, exc)
            _audit_delivery_failure(db, ticket_id, kind, str(exc))
    finally:
        db.close()


_last_failure_audit = 0.0


def _audit_delivery_failure(db: Session, ticket_id: int, kind: str, error: str) -> None:
    """One audit row per 10 min at most: a dead token must not flood the audit."""
    global _last_failure_audit
    now = time.monotonic()
    if now - _last_failure_audit < 600:
        return
    _last_failure_audit = now
    from app.audit import log_action

    log_action(
        db,
        actor="system",
        action="ticket.slack_delivery_failed",
        target=f"ticket:{ticket_id}",
        details={"kind": kind, "error": error[:300]},
    )


# --- Queue ----------------------------------------------------------------------

_executor: ThreadPoolExecutor | None = None
_executor_lock = threading.Lock()
_slots = threading.BoundedSemaphore(MAX_QUEUED)
# Tests flip this to run jobs synchronously.
run_inline = False


def _get_executor() -> ThreadPoolExecutor:
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="slack-outbox")
        return _executor


def _submit(job: Callable[[], None]) -> Future | None:
    if run_inline:
        fut: Future = Future()
        try:
            job()
            fut.set_result(None)
        except Exception as exc:  # noqa: BLE001
            fut.set_exception(exc)
        return fut
    if not _slots.acquire(blocking=False):
        logger.warning("slack outbox full — dropping event")
        return None

    def _wrapped() -> None:
        try:
            job()
        except Exception:  # noqa: BLE001 — never kill the worker thread
            logger.exception("slack outbox job failed")
        finally:
            _slots.release()

    try:
        return _get_executor().submit(_wrapped)
    except RuntimeError:
        _slots.release()
        return None


def enqueue_ticket_event(
    ticket_id: int,
    kind: str,
    *,
    message_id: int | None = None,
    old_status: str | None = None,
) -> Future | None:
    return _submit(lambda: _run_event(ticket_id, kind, message_id, old_status))


# --- Admin test -----------------------------------------------------------------


def test_connection(row: TicketingSettings, app_settings: Any) -> tuple[bool, str]:
    """Synchronous probe for the admin « Tester » button."""
    from app.ticketing.settings_service import slack_secrets

    secrets = slack_secrets(row, app_settings)
    mode = row.slack_mode or "off"
    text = ":white_check_mark: Test de liaison Slack depuis le bastion — ticketing opérationnel."
    try:
        if mode == "webhook":
            if not secrets["webhook_url"]:
                return False, "URL de webhook absente."
            post_webhook(secrets["webhook_url"], text)
            return True, "Message de test envoyé via le webhook."
        if mode == "bot":
            if not secrets["bot_token"]:
                return False, "Token bot absent."
            auth = api_call(secrets["bot_token"], "auth.test", {})
            api_call(
                secrets["bot_token"],
                "chat.postMessage",
                {"channel": row.slack_channel_id, "text": text},
            )
            team = auth.get("team") or "?"
            hint = "" if secrets["signing_secret"] else (
                " Signing secret absent : les réponses Slack ne remonteront pas."
            )
            return True, f"Connecté à l'espace « {team} », message posté.{hint}"
        return False, "Liaison Slack désactivée."
    except (SlackError, httpx.HTTPError) as exc:
        return False, str(exc)[:300]


# --- Inbound (Events API) -------------------------------------------------------


def verify_signature(
    signing_secret: str,
    timestamp: str | None,
    body: bytes,
    signature: str | None,
    *,
    now: float | None = None,
) -> bool:
    """Slack v0 request signature (HMAC-SHA256 over ``v0:{ts}:{body}``)."""
    if not signing_secret or not timestamp or not signature:
        return False
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    current = time.time() if now is None else now
    if abs(current - ts) > MAX_SIGNATURE_AGE_SEC:
        return False
    base = b"v0:" + str(ts).encode() + b":" + body
    expected = "v0=" + hmac.new(signing_secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


_user_cache: dict[str, tuple[str, float]] = {}
_USER_CACHE_TTL = 3600.0


def resolve_user_name(token: str | None, user_id: str | None) -> str:
    if not user_id:
        return "Slack"
    hit = _user_cache.get(user_id)
    if hit and hit[1] > time.monotonic():
        return hit[0]
    name = user_id
    if token:
        try:
            resp = _http_get(
                f"{SLACK_API}/users.info",
                params={"user": user_id},
                headers={"Authorization": f"Bearer {token}"},
            )
            data = resp.json()
            if data.get("ok"):
                user = data.get("user") or {}
                profile = user.get("profile") or {}
                name = (
                    profile.get("display_name")
                    or profile.get("real_name")
                    or user.get("real_name")
                    or user.get("name")
                    or user_id
                )
        except (httpx.HTTPError, ValueError):
            logger.debug("slack users.info failed", exc_info=True)
    if len(_user_cache) > 2000:
        _user_cache.clear()
    _user_cache[user_id] = (name, time.monotonic() + _USER_CACHE_TTL)
    return name


def handle_event(db: Session, app_settings: Any, payload: dict[str, Any]) -> str:
    """Apply one verified ``event_callback``. Returns a short outcome tag."""
    from app.ticketing import service
    from app.ticketing.settings_service import ensure_ticketing_settings, slack_secrets

    event = payload.get("event") or {}
    if event.get("type") != "message":
        return "ignored:type"
    # Our own posts (bot_id) and edits / joins / deletions (subtype) are skipped.
    if event.get("bot_id") or event.get("subtype") not in (None, "thread_broadcast"):
        return "ignored:subtype"
    ts = event.get("ts")
    thread_ts = event.get("thread_ts")
    if not ts or not thread_ts or thread_ts == ts:
        return "ignored:not_thread_reply"
    row = ensure_ticketing_settings(db)
    if not row.enabled or row.slack_mode != "bot":
        return "ignored:disabled"
    ticket = (
        db.query(Ticket)
        .filter(
            Ticket.slack_channel_id == event.get("channel"),
            Ticket.slack_thread_ts == thread_ts,
        )
        .first()
    )
    if ticket is None:
        return "ignored:unknown_thread"
    text = slack_text_to_plain(event.get("text"))
    if not text:
        return "ignored:empty"
    token = slack_secrets(row, app_settings)["bot_token"]
    author = resolve_user_name(token, event.get("user"))

    command = text.split()[0].lower() if text.startswith("!") else ""
    if command in SLACK_COMMANDS:
        try:
            service.change_status(
                db,
                ticket,
                SLACK_COMMANDS[command],
                actor=f"slack:{event.get('user') or '?'}",
                actor_name=f"{author} (Slack)",
            )
        except service.TicketError:
            return "ignored:bad_status"
        return "status"
    if ticket.status == "closed":
        return "ignored:closed"
    try:
        msg = service.add_message(
            db,
            ticket,
            author_kind="slack",
            author_name=author,
            author_email=None,
            body=text,
            slack_ts=ts,
        )
    except service.TicketError:
        return "ignored:invalid"
    return "message" if msg is not None else "duplicate"
