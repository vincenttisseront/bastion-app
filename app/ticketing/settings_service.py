"""Ticketing settings singleton, recipients parsing and Slack secret storage."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from app import re_safe
from app.audit import log_action
from app.models import TICKET_PRIORITIES, TicketingSettings, utcnow
from app.secret_crypto import decrypt_secret, encrypt_secret

logger = logging.getLogger(__name__)

SETTINGS_ID = 1
SLACK_MODES = ("off", "webhook", "bot")
MAX_RECIPIENTS = 50

_EMAIL_RE = re_safe.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")
# Public channel C…, private channel / legacy group G….
_CHANNEL_RE = re_safe.compile(r"^[CG][A-Z0-9]{6,20}$")
# Incoming webhooks only live on hooks.slack.com: pinning the host keeps the
# admin form from turning the bastion into an SSRF relay.
_WEBHOOK_RE = re_safe.compile(r"^https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{10,200}$")
_SPLIT_RE = re_safe.compile(r"[\s,;]+")


class TicketingSettingsError(ValueError):
    pass


def ensure_ticketing_settings(db: Session) -> TicketingSettings:
    row = db.get(TicketingSettings, SETTINGS_ID)
    if row is not None:
        return row
    row = TicketingSettings(id=SETTINGS_ID, enabled=False, slack_mode="off")
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def ticketing_enabled(db: Session | None) -> bool:
    if db is None:
        return False
    try:
        row = db.get(TicketingSettings, SETTINGS_ID)
    except Exception:  # noqa: BLE001 — never break page chrome on a missing table
        logger.debug("ticketing_settings unavailable", exc_info=True)
        return False
    return bool(row and row.enabled)


def parse_recipients(raw: str | None) -> list[str]:
    """Split a free-text list of e-mails. Raises on any invalid entry."""
    out: list[str] = []
    seen: set[str] = set()
    for part in _SPLIT_RE.split(raw or ""):
        addr = part.strip().lower()
        if not addr:
            continue
        if not _EMAIL_RE.match(addr):
            raise TicketingSettingsError(f"Adresse e-mail invalide : {part.strip()}")
        if addr not in seen:
            seen.add(addr)
            out.append(addr)
    if len(out) > MAX_RECIPIENTS:
        raise TicketingSettingsError(f"{MAX_RECIPIENTS} destinataires maximum.")
    return out


def normalize_recipients(raw: str | None) -> str | None:
    addrs = parse_recipients(raw)
    return "\n".join(addrs) if addrs else None


def validate_channel_id(raw: str | None) -> str | None:
    value = (raw or "").strip().upper()
    if not value:
        return None
    if not _CHANNEL_RE.match(value):
        raise TicketingSettingsError(
            "Identifiant de canal Slack invalide (ex. C0123ABCDEF — clic droit sur le "
            "canal › Copier le lien, dernière partie de l'URL)."
        )
    return value


def validate_priority(raw: str | None) -> str:
    value = (raw or "normal").strip().lower()
    if value not in TICKET_PRIORITIES:
        raise TicketingSettingsError("Priorité inconnue.")
    return value


def _decrypt_or_none(ciphertext: str | None, settings: Any) -> str | None:
    if not ciphertext:
        return None
    try:
        return decrypt_secret(ciphertext, settings)
    except Exception:  # noqa: BLE001 — rotated key: treat as unset
        logger.warning("ticketing: cannot decrypt a Slack secret (key rotated?)")
        return None


def slack_secrets(row: TicketingSettings, settings: Any) -> dict[str, str | None]:
    return {
        "webhook_url": _decrypt_or_none(row.slack_webhook_url_encrypted, settings),
        "bot_token": _decrypt_or_none(row.slack_bot_token_encrypted, settings),
        "signing_secret": _decrypt_or_none(row.slack_signing_secret_encrypted, settings),
    }


def settings_view(row: TicketingSettings) -> dict[str, Any]:
    """Template-safe view: never the secrets themselves, only whether they are set."""
    return {
        "enabled": bool(row.enabled),
        "default_recipients": row.default_recipients or "",
        "notify_requester": bool(row.notify_requester),
        "slack_mode": row.slack_mode or "off",
        "slack_channel_id": row.slack_channel_id or "",
        "has_webhook_url": bool(row.slack_webhook_url_encrypted),
        "has_bot_token": bool(row.slack_bot_token_encrypted),
        "has_signing_secret": bool(row.slack_signing_secret_encrypted),
        "slack_last_test_at": row.slack_last_test_at,
        "slack_last_test_ok": row.slack_last_test_ok,
        "slack_last_test_error": row.slack_last_test_error,
        "updated_at": row.updated_at,
        "updated_by": row.updated_by,
    }


def update_ticketing_settings(
    db: Session,
    settings: Any,
    *,
    actor: str,
    ip_address: str | None,
    enabled: bool,
    default_recipients: str,
    notify_requester: bool,
    slack_mode: str,
    slack_channel_id: str,
    slack_webhook_url: str = "",
    slack_bot_token: str = "",
    slack_signing_secret: str = "",
    clear_slack_secrets: bool = False,
) -> TicketingSettings:
    """Save the form. Blank secret fields keep the stored value."""
    row = ensure_ticketing_settings(db)
    mode = (slack_mode or "off").strip().lower()
    if mode not in SLACK_MODES:
        raise TicketingSettingsError("Mode Slack inconnu.")
    recipients = normalize_recipients(default_recipients)

    # Only the fields of the selected mode are read: the others are hidden in
    # the form, and a browser may autofill them (saved login in the channel
    # field, password in a secret field) without the admin seeing it.
    if mode == "bot":
        channel = validate_channel_id(slack_channel_id)
    else:
        channel = row.slack_channel_id
    webhook = (slack_webhook_url or "").strip() if mode == "webhook" else ""
    token = (slack_bot_token or "").strip() if mode == "bot" else ""
    signing = (slack_signing_secret or "").strip() if mode == "bot" else ""
    if webhook and not _WEBHOOK_RE.match(webhook):
        raise TicketingSettingsError(
            "URL de webhook Slack invalide (attendu : https://hooks.slack.com/services/…)."
        )
    if token and not token.startswith("xoxb-"):
        raise TicketingSettingsError("Le token bot Slack doit commencer par « xoxb- ».")
    if signing and not re_safe.match(r"^[0-9a-fA-F]{16,128}$", signing):
        raise TicketingSettingsError("Signing secret Slack invalide (chaîne hexadécimale).")

    if clear_slack_secrets:
        row.slack_webhook_url_encrypted = None
        row.slack_bot_token_encrypted = None
        row.slack_signing_secret_encrypted = None
    if webhook:
        row.slack_webhook_url_encrypted = encrypt_secret(webhook, settings)
    if token:
        row.slack_bot_token_encrypted = encrypt_secret(token, settings)
    if signing:
        row.slack_signing_secret_encrypted = encrypt_secret(signing, settings)

    if mode == "webhook" and not row.slack_webhook_url_encrypted:
        raise TicketingSettingsError("Mode webhook : renseigner l'URL du webhook entrant.")
    if mode == "bot":
        if not row.slack_bot_token_encrypted:
            raise TicketingSettingsError("Mode bot : renseigner le token bot (xoxb-…).")
        if not channel:
            raise TicketingSettingsError("Mode bot : renseigner l'identifiant du canal.")

    row.enabled = bool(enabled)
    row.default_recipients = recipients
    row.notify_requester = bool(notify_requester)
    row.slack_mode = mode
    row.slack_channel_id = channel
    row.updated_at = utcnow()
    row.updated_by = actor
    db.commit()
    log_action(
        db,
        actor=actor,
        action="ticket.settings_updated",
        target="ticketing",
        details={
            "enabled": row.enabled,
            "slack_mode": mode,
            "recipients": len(parse_recipients(recipients)),
            "secrets_cleared": bool(clear_slack_secrets),
        },
        ip_address=ip_address,
    )
    return row


def record_slack_test(db: Session, row: TicketingSettings, ok: bool, error: str | None) -> None:
    row.slack_last_test_at = utcnow()
    row.slack_last_test_ok = ok
    row.slack_last_test_error = (error or None) and error[:500]
    db.commit()
