"""Slack Events API receiver for the incident desk (bot mode).

Public by necessity (Slack calls it from the Internet): no SSO, every request
must carry a valid ``X-Slack-Signature`` made with the configured signing
secret. Slack expects an answer within 3 s, so the event itself is applied in a
background task after the 200.
"""

from __future__ import annotations

import json
import logging
import threading
import time

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.request_client_ip import client_ip_from_request
from app.sso_settings import Settings, get_settings
from app.ticketing import slack
from app.ticketing.settings_service import ensure_ticketing_settings, slack_secrets

logger = logging.getLogger(__name__)

router = APIRouter(tags=["integrations"])

EVENTS_PATH = "/api/integrations/slack/events"
MAX_BODY_BYTES = 64 * 1024

_bad_sig_lock = threading.Lock()
_bad_sig_last: dict[str, float] = {}


def _audit_bad_signature(db: Session, ip: str) -> None:
    now = time.monotonic()
    with _bad_sig_lock:
        if now - _bad_sig_last.get(ip, 0.0) < 300:
            return
        _bad_sig_last[ip] = now
        if len(_bad_sig_last) > 2048:
            _bad_sig_last.clear()
    from app.audit import log_action

    log_action(
        db,
        actor="anonymous",
        action="ticket.slack_signature_invalid",
        target="slack_events",
        ip_address=ip,
    )


def _apply_event(payload: dict) -> None:
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        outcome = slack.handle_event(db, get_settings(), payload)
        logger.info("slack event %s → %s", payload.get("event_id"), outcome)
    except Exception:  # noqa: BLE001
        logger.exception("slack event processing failed")
    finally:
        db.close()


@router.post(EVENTS_PATH, include_in_schema=False)
async def slack_events(
    request: Request,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        return Response(status_code=413)
    row = ensure_ticketing_settings(db)
    if not row.enabled or row.slack_mode != "bot":
        return Response(status_code=404)
    signing_secret = slack_secrets(row, settings)["signing_secret"]
    if not signing_secret or not slack.verify_signature(
        signing_secret,
        request.headers.get("x-slack-request-timestamp"),
        body,
        request.headers.get("x-slack-signature"),
    ):
        _audit_bad_signature(db, client_ip_from_request(request) or "unknown")
        return Response(status_code=401)
    try:
        payload = json.loads(body or b"{}")
    except ValueError:
        return Response(status_code=400)
    if not isinstance(payload, dict):
        return Response(status_code=400)
    kind = payload.get("type")
    if kind == "url_verification":
        return JSONResponse({"challenge": str(payload.get("challenge") or "")})
    if kind == "event_callback":
        background.add_task(_apply_event, payload)
    return Response(status_code=200)
