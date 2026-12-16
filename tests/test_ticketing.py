"""Incident desk: portal /support, admin /admin/tickets, notifications, Slack link."""

from __future__ import annotations

import hashlib
import hmac
import json
import time

import httpx
import pytest

from app.models import (
    AccessGrant,
    App,
    AuditLog,
    Ticket,
    TicketCategory,
    TicketingSettings,
    TicketMessage,
)
from app.secret_crypto import encrypt_secret
from app.sso_settings import Settings
from app.ticketing import notify, slack
from app.ticketing import service as tk_service
from tests.conftest import csrf_token_for

ALICE = {
    "X-Email": "alice@example.com",
    "X-Preferred-Username": "alice",
    "X-User-Id": "kc-user-alice",
    "X-Groups": "team-ops",
}
BOB = {
    "X-Email": "bob@example.com",
    "X-Preferred-Username": "bob",
    "X-User-Id": "kc-user-bob",
    "X-Groups": "team-ops",
}
ADMIN = {"X-Email": "admin@example.com", "X-Groups": "portal-admins"}

SIGNING_SECRET = "0123456789abcdef0123456789abcdef"
BOT_TOKEN = "xoxb-test-token"
WEBHOOK = "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXX"


def _crypto_settings() -> Settings:
    return Settings(
        portal_secret_encryption_key="test-encryption-key-for-pytest-only",
        database_url="sqlite://",
    )


@pytest.fixture(autouse=True)
def _capture(monkeypatch):
    """Capture e-mails and run Slack jobs inline."""
    sent: list[dict] = []
    import app.mail.outbox as outbox

    monkeypatch.setattr(outbox, "_sender", lambda **kw: sent.append(kw))
    monkeypatch.setattr(slack, "run_inline", True)
    monkeypatch.setattr(slack, "_last_failure_audit", 0.0)
    slack._user_cache.clear()
    notify.reset_for_tests()
    return sent


def _wait_mail(sent: list[dict], n: int) -> list[dict]:
    from app.mail import outbox

    # Drain the single-worker outbox.
    outbox._get_executor().submit(lambda: None).result(timeout=5)
    assert len(sent) >= n, sent
    return sent


def _enable(db, **extra) -> TicketingSettings:
    row = db.get(TicketingSettings, 1) or TicketingSettings(id=1)
    row.enabled = True
    row.notify_requester = True
    row.default_recipients = "support@example.com"
    row.slack_mode = "off"
    for key, value in extra.items():
        setattr(row, key, value)
    db.merge(row)
    db.commit()
    return row


def _csrf(client) -> str:
    return csrf_token_for(client)


def _create(client, headers=ALICE, **form) -> httpx.Response:
    data = {"subject": "VPN KO", "body": "Impossible de me connecter", **form}
    data["csrf_token"] = _csrf(client)
    return client.post("/support", data=data, headers=headers, follow_redirects=False)


# --- Portal -------------------------------------------------------------------


def test_support_hidden_when_disabled(client, db_session):
    assert client.get("/support", headers=ALICE).status_code == 404
    page = client.get("/apps", headers=ALICE)
    assert 'href="/support"' not in page.text


def test_support_page_lists_accessible_apps(client, db_session):
    """Regression: the app picker must use App.label, not a non-existent App.name."""
    _enable(db_session)
    app = App(
        slug="mantis",
        label="Mantis",
        upstream_url="https://10.0.31.112/",
        access_mode="subdomain_proxy",
        enabled=True,
    )
    db_session.add(app)
    db_session.commit()
    db_session.add(
        AccessGrant(
            subject_type="user",
            keycloak_user_id="kc-user-alice",
            resource_type="application",
            application_id=app.id,
            access_level="launch",
            granted_by="admin@example.com",
        )
    )
    db_session.commit()

    page = client.get("/support", headers=ALICE)
    assert page.status_code == 200
    assert "Mantis" in page.text


def test_user_declares_incident_and_agents_are_mailed(client, db_session, _capture):
    _enable(db_session)
    cat = TicketCategory(name="Réseau", recipients="net@example.com", default_priority="high")
    db_session.add(cat)
    db_session.commit()

    page = client.get("/support", headers=ALICE)
    assert page.status_code == 200
    assert "Déclarer un incident" in page.text
    assert "Réseau" in page.text

    resp = _create(client, category_id=str(cat.id))
    assert resp.status_code == 302
    ticket = db_session.query(Ticket).one()
    assert resp.headers["location"] == f"/support/{ticket.id}"
    assert ticket.requester_email == "alice@example.com"
    assert ticket.requester_keycloak_id == "kc-user-alice"
    assert ticket.priority == "high"  # from the category
    assert ticket.status == "open"
    assert [m.author_kind for m in ticket.messages] == ["requester"]

    sent = _wait_mail(_capture, 3)
    to = sorted(m["to_email"] for m in sent)
    assert to == ["alice@example.com", "net@example.com", "support@example.com"]
    assert any("Nouvel incident" in m["subject"] for m in sent)
    audit = db_session.query(AuditLog).filter_by(action="ticket.created").one()
    assert audit.event_code == "BST-TKT-0001"


def test_topbar_shows_support_link_when_enabled(client, db_session):
    _enable(db_session)
    assert 'href="/support"' in client.get("/apps", headers=ALICE).text


def test_create_requires_csrf(client, db_session):
    _enable(db_session)
    resp = client.post(
        "/support", data={"subject": "x", "body": "y"}, headers=ALICE, follow_redirects=False
    )
    assert resp.status_code == 403
    assert db_session.query(Ticket).count() == 0


def test_create_validation_errors_flash(client, db_session):
    _enable(db_session)
    resp = _create(client, subject="   ")
    assert resp.status_code == 302
    assert resp.headers["location"].startswith("/support")
    assert db_session.query(Ticket).count() == 0


def test_other_user_cannot_see_or_post(client, db_session):
    _enable(db_session)
    _create(client)
    ticket = db_session.query(Ticket).one()
    assert client.get(f"/support/{ticket.id}", headers=BOB).status_code == 404
    assert client.get(f"/support/{ticket.id}/messages", headers=BOB).status_code == 404
    resp = client.post(
        f"/support/{ticket.id}/messages",
        data={"body": "hack", "csrf_token": _csrf(client)},
        headers=BOB,
    )
    assert resp.status_code == 404
    assert "VPN KO" not in client.get("/support", headers=BOB).text


def test_chat_roundtrip_user_and_agent(client, db_session, _capture):
    _enable(db_session)
    _create(client)
    ticket = db_session.query(Ticket).one()

    page = client.get(f"/support/{ticket.id}", headers=ALICE)
    assert page.status_code == 200
    assert "data-ticket-chat" in page.text
    assert "Impossible de me connecter" in page.text

    # Agent answers (JSON / fetch path).
    resp = client.post(
        f"/admin/tickets/{ticket.id}/messages",
        data={"body": "Pouvez-vous redémarrer ?", "csrf_token": _csrf(client)},
        headers={**ADMIN, "Accept": "application/json"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["message"]["kind"] == "agent"
    db_session.refresh(ticket)
    assert ticket.status == "in_progress"

    # User polls and sees the agent line.
    first_id = ticket.messages[0].id
    poll = client.get(f"/support/{ticket.id}/messages?after={first_id}", headers=ALICE)
    data = poll.json()
    assert [m["body"] for m in data["messages"]] == ["Pouvez-vous redémarrer ?"]
    assert data["ticket"]["status"] == "in_progress"

    # User replies with a plain form post (no JS).
    resp = client.post(
        f"/support/{ticket.id}/messages",
        data={"body": "C'est bon merci", "csrf_token": _csrf(client)},
        headers=ALICE,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    bodies = [m.body for m in db_session.query(TicketMessage).order_by(TicketMessage.id)]
    assert bodies[-1] == "C'est bon merci"


def test_requester_reply_reopens_waiting_ticket(db_session):
    _enable(db_session)
    req = tk_service.Requester(email="alice@example.com", name="Alice")
    ticket = tk_service.create_ticket(db_session, req, subject="S", body="B", notify=False)
    tk_service.change_status(db_session, ticket, "waiting_user", actor="admin", notify=False)
    tk_service.add_message(
        db_session, ticket, author_kind="requester", author_name="Alice",
        author_email=req.email, body="voilà", notify=False,
    )
    assert ticket.status == "in_progress"
    tk_service.change_status(db_session, ticket, "resolved", actor="admin", notify=False)
    tk_service.add_message(
        db_session, ticket, author_kind="requester", author_name="Alice",
        author_email=req.email, body="ça recommence", notify=False,
    )
    assert ticket.status == "open"
    assert ticket.resolved_at is None


def test_user_resolves_then_closes_and_chat_locks(client, db_session, _capture):
    _enable(db_session)
    _create(client)
    ticket = db_session.query(Ticket).one()
    url = f"/support/{ticket.id}/status"
    for action, expected in (("resolve", "resolved"), ("reopen", "open"), ("close", "closed")):
        resp = client.post(
            url, data={"action": action, "csrf_token": _csrf(client)}, headers=ALICE,
            follow_redirects=False,
        )
        assert resp.status_code == 302
        db_session.refresh(ticket)
        assert ticket.status == expected
    # Reopen is only offered from « resolved ».
    client.post(url, data={"action": "reopen", "csrf_token": _csrf(client)}, headers=ALICE)
    db_session.refresh(ticket)
    assert ticket.status == "closed"
    resp = client.post(
        f"/support/{ticket.id}/messages",
        data={"body": "encore", "csrf_token": _csrf(client)},
        headers={**ALICE, "Accept": "application/json"},
    )
    assert resp.status_code == 400
    page = client.get(f"/support/{ticket.id}", headers=ALICE)
    assert "data-chat-form" not in page.text


def test_open_ticket_quota(db_session):
    req = tk_service.Requester(email="alice@example.com")
    for i in range(tk_service.MAX_OPEN_TICKETS_PER_USER):
        tk_service.create_ticket(db_session, req, subject=f"S{i}", body="B", notify=False)
    with pytest.raises(tk_service.TicketError):
        tk_service.create_ticket(db_session, req, subject="one more", body="B", notify=False)


def test_chat_mail_throttled(db_session, _capture):
    _enable(db_session)
    req = tk_service.Requester(email="alice@example.com", name="Alice")
    ticket = tk_service.create_ticket(db_session, req, subject="S", body="B", notify=False)
    for text in ("un", "deux", "trois"):
        tk_service.add_message(
            db_session, ticket, author_kind="agent", author_name="Agent",
            author_email="admin@example.com", body=text,
        )
    sent = _wait_mail(_capture, 1)
    assert [m["to_email"] for m in sent] == ["alice@example.com"]


# --- Admin ----------------------------------------------------------------------


def test_admin_pages_require_admin(client, db_session):
    _enable(db_session)
    assert client.get("/admin/tickets", headers=ALICE).status_code in (302, 303, 403)
    assert client.get("/admin/tickets/settings", headers=ALICE).status_code in (302, 303, 403)


def test_admin_list_detail_and_update(client, db_session, _capture):
    _enable(db_session)
    _create(client)
    ticket = db_session.query(Ticket).one()

    listing = client.get("/admin/tickets", headers=ADMIN)
    assert listing.status_code == 200
    assert ticket.reference in listing.text
    assert ticket.reference in client.get("/admin/tickets?q=INC-1", headers=ADMIN).text
    # « Toutes catégories » submits an empty category.
    assert client.get("/admin/tickets?status=all&category=&q=", headers=ADMIN).status_code == 200

    detail = client.get(f"/admin/tickets/{ticket.id}", headers=ADMIN)
    assert detail.status_code == 200
    assert "Traitement" in detail.text

    resp = client.post(
        f"/admin/tickets/{ticket.id}/update",
        data={
            "status": "waiting_user",
            "priority": "critical",
            "assignee": "tech@example.com",
            "csrf_token": _csrf(client),
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.refresh(ticket)
    assert (ticket.status, ticket.priority, ticket.assignee) == (
        "waiting_user", "critical", "tech@example.com",
    )
    assert any(m.author_kind == "system" for m in ticket.messages)
    actions = {a.action for a in db_session.query(AuditLog).all()}
    assert {"ticket.status_changed", "ticket.priority_changed", "ticket.assigned"} <= actions
    # Assignee e-mail now part of agent recipients.
    assert "tech@example.com" in notify.agent_recipients(db_session, ticket)


def test_sidebar_badge_counts_tickets_to_handle(client, db_session):
    _enable(db_session)
    _create(client)
    page = client.get("/admin/tickets", headers=ADMIN)
    assert 'aria-label="1 tickets à traiter"' in page.text


def test_admin_settings_and_categories(client, db_session):
    resp = client.post(
        "/admin/tickets/settings",
        data={
            "enabled": "1",
            "default_recipients": "a@example.com, b@example.com\nA@example.com",
            "notify_requester": "1",
            "slack_mode": "webhook",
            "slack_webhook_url": WEBHOOK,
            "csrf_token": _csrf(client),
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    row = db_session.get(TicketingSettings, 1)
    db_session.refresh(row)
    assert row.enabled is True
    assert row.default_recipients == "a@example.com\nb@example.com"
    assert row.slack_mode == "webhook"
    assert row.slack_webhook_url_encrypted and WEBHOOK not in row.slack_webhook_url_encrypted

    page = client.get("/admin/tickets/settings", headers=ADMIN)
    assert page.status_code == 200
    assert WEBHOOK not in page.text  # secrets never rendered

    resp = client.post(
        "/admin/tickets/categories",
        data={
            "name": "Messagerie",
            "recipients": "mail-team@example.com",
            "default_priority": "high",
            "enabled": "1",
            "csrf_token": _csrf(client),
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    cat = db_session.query(TicketCategory).one()
    assert (cat.name, cat.default_priority) == ("Messagerie", "high")

    resp = client.post(
        f"/admin/tickets/categories/{cat.id}/delete",
        data={"csrf_token": _csrf(client)},
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.expire_all()
    assert db_session.query(TicketCategory).count() == 0


@pytest.mark.parametrize(
    "form",
    [
        {"default_recipients": "not-an-email"},
        {"slack_mode": "webhook", "slack_webhook_url": "https://evil.example.com/hook"},
        {"slack_mode": "bot", "slack_bot_token": "xoxp-user-token", "slack_channel_id": "C0123ABCD"},
        {"slack_mode": "bot", "slack_bot_token": BOT_TOKEN, "slack_channel_id": "#general"},
    ],
)
def test_admin_settings_rejects_invalid(client, db_session, form):
    resp = client.post(
        "/admin/tickets/settings",
        data={"enabled": "1", **form, "csrf_token": _csrf(client)},
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    row = db_session.get(TicketingSettings, 1)
    assert row is None or not row.enabled


def test_admin_settings_ignores_fields_of_other_slack_modes(client, db_session):
    """Browser autofill in hidden Slack fields must not block saving (mode off)."""
    resp = client.post(
        "/admin/tickets/settings",
        data={
            "enabled": "1",
            "default_recipients": "support@example.com",
            "slack_mode": "off",
            # What a password manager drops into the hidden fields.
            "slack_channel_id": "admin",
            "slack_webhook_url": "hunter2-password",
            "slack_bot_token": "hunter2-password",
            "slack_signing_secret": "hunter2-password",
            "csrf_token": _csrf(client),
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    row = db_session.get(TicketingSettings, 1)
    db_session.refresh(row)
    assert row.enabled is True
    assert row.slack_mode == "off"
    assert row.slack_channel_id is None
    assert row.slack_webhook_url_encrypted is None
    assert row.slack_bot_token_encrypted is None
    assert row.slack_signing_secret_encrypted is None

    # Webhook mode: the bot-only fields are ignored, the webhook is kept.
    resp = client.post(
        "/admin/tickets/settings",
        data={
            "enabled": "1",
            "slack_mode": "webhook",
            "slack_webhook_url": WEBHOOK,
            "slack_channel_id": "admin",
            "slack_bot_token": "hunter2-password",
            "csrf_token": _csrf(client),
        },
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    db_session.refresh(row)
    assert row.slack_mode == "webhook"
    assert row.slack_webhook_url_encrypted
    assert row.slack_bot_token_encrypted is None
    assert row.slack_channel_id is None


def test_admin_settings_page_disables_autofill_on_slack_fields(client, db_session):
    page = client.get("/admin/tickets/settings", headers=ADMIN)
    assert page.status_code == 200
    for field in ("slack_webhook_url", "slack_bot_token", "slack_signing_secret"):
        tag = page.text.split(f'name="{field}"', 1)[1].split(">", 1)[0]
        assert 'autocomplete="new-password"' in tag
    tag = page.text.split('name="slack_channel_id"', 1)[1].split(">", 1)[0]
    assert 'autocomplete="off"' in tag


# --- Slack ----------------------------------------------------------------------


class _FakeSlack:
    def __init__(self):
        self.calls: list[tuple[str, dict]] = []
        self.ts = 1000

    def post(self, url, *, json, headers=None):
        self.calls.append((url, json))
        if url.startswith(slack.SLACK_API):
            self.ts += 1
            body = {"ok": True, "channel": json.get("channel"), "ts": f"{self.ts}.0001", "team": "Acme"}
            return httpx.Response(200, json=body)
        return httpx.Response(200, text="ok")

    def get(self, url, *, params, headers=None):
        return httpx.Response(
            200, json={"ok": True, "user": {"profile": {"display_name": "Marc (N2)"}}}
        )


@pytest.fixture()
def fake_slack(monkeypatch):
    fake = _FakeSlack()
    monkeypatch.setattr(slack, "_http_post", fake.post)
    monkeypatch.setattr(slack, "_http_get", fake.get)
    return fake


def _bot_mode(db):
    s = _crypto_settings()
    return _enable(
        db,
        slack_mode="bot",
        slack_channel_id="C0SUPPORT1",
        slack_bot_token_encrypted=encrypt_secret(BOT_TOKEN, s),
        slack_signing_secret_encrypted=encrypt_secret(SIGNING_SECRET, s),
    )


def test_webhook_mode_posts_new_ticket(client, db_session, fake_slack):
    _enable(
        db_session,
        slack_mode="webhook",
        slack_webhook_url_encrypted=encrypt_secret(WEBHOOK, _crypto_settings()),
    )
    _create(client, subject="<!channel> panne")
    assert len(fake_slack.calls) == 1
    url, payload = fake_slack.calls[0]
    assert url == WEBHOOK
    assert "INC-00001" in payload["text"]
    # User text cannot ping the channel.
    assert "<!channel>" not in payload["text"]
    assert "&lt;!channel&gt;" in payload["text"]


def test_bot_mode_threads_ticket_and_replies(client, db_session, fake_slack):
    _bot_mode(db_session)
    _create(client)
    ticket = db_session.query(Ticket).one()
    db_session.refresh(ticket)
    assert ticket.slack_channel_id == "C0SUPPORT1"
    assert ticket.slack_thread_ts == "1001.0001"

    client.post(
        f"/admin/tickets/{ticket.id}/messages",
        data={"body": "On regarde", "csrf_token": _csrf(client)},
        headers={**ADMIN, "Accept": "application/json"},
    )
    replies = [p for _, p in fake_slack.calls if p.get("thread_ts")]
    assert replies and replies[-1]["thread_ts"] == "1001.0001"
    assert "On regarde" in replies[-1]["text"]


def _signed(body: dict, secret: str = SIGNING_SECRET, ts: int | None = None):
    raw = json.dumps(body).encode()
    stamp = str(ts if ts is not None else int(time.time()))
    sig = "v0=" + hmac.new(secret.encode(), b"v0:" + stamp.encode() + b":" + raw, hashlib.sha256).hexdigest()
    return raw, {
        "X-Slack-Request-Timestamp": stamp,
        "X-Slack-Signature": sig,
        "Content-Type": "application/json",
        "X-Test-Omit-Internal-Token": "1",
    }


def test_slack_url_verification_and_bad_signature(client, db_session, fake_slack):
    _bot_mode(db_session)
    raw, headers = _signed({"type": "url_verification", "challenge": "abc"})
    resp = client.post("/api/integrations/slack/events", content=raw, headers=headers)
    assert resp.status_code == 200
    assert resp.json() == {"challenge": "abc"}

    raw, headers = _signed({"type": "url_verification", "challenge": "abc"}, secret="f" * 32)
    resp = client.post("/api/integrations/slack/events", content=raw, headers=headers)
    assert resp.status_code == 401
    assert db_session.query(AuditLog).filter_by(action="ticket.slack_signature_invalid").count() == 1

    raw, headers = _signed({"type": "url_verification"}, ts=int(time.time()) - 3600)
    assert client.post("/api/integrations/slack/events", content=raw, headers=headers).status_code == 401


def test_slack_events_disabled_is_404(client, db_session):
    _enable(db_session)  # slack off
    raw, headers = _signed({"type": "url_verification", "challenge": "abc"})
    assert client.post("/api/integrations/slack/events", content=raw, headers=headers).status_code == 404


def test_slack_thread_reply_lands_in_ticket_chat(client, db_session, fake_slack, _capture):
    _bot_mode(db_session)
    _create(client)
    ticket = db_session.query(Ticket).one()
    db_session.refresh(ticket)

    event = {
        "type": "event_callback",
        "event_id": "Ev1",
        "event": {
            "type": "message",
            "channel": ticket.slack_channel_id,
            "user": "U123",
            "text": "Redémarrez <https://vpn.example.com|le client VPN> svp",
            "ts": "2000.0001",
            "thread_ts": ticket.slack_thread_ts,
        },
    }
    raw, headers = _signed(event)
    resp = client.post("/api/integrations/slack/events", content=raw, headers=headers)
    assert resp.status_code == 200
    # Slack retries the same event: imported once.
    raw, headers = _signed(event)
    client.post("/api/integrations/slack/events", content=raw, headers=headers)

    db_session.expire_all()
    slack_msgs = db_session.query(TicketMessage).filter_by(author_kind="slack").all()
    assert len(slack_msgs) == 1
    assert slack_msgs[0].author_name == "Marc (N2)"
    assert slack_msgs[0].body == "Redémarrez le client VPN (https://vpn.example.com) svp"
    assert db_session.get(Ticket, ticket.id).status == "in_progress"

    # Bot echoes are ignored.
    echo = {**event, "event": {**event["event"], "ts": "2000.0002", "bot_id": "B1"}}
    raw, headers = _signed(echo)
    client.post("/api/integrations/slack/events", content=raw, headers=headers)
    db_session.expire_all()
    assert db_session.query(TicketMessage).filter_by(author_kind="slack").count() == 1


def test_slack_command_resolves_ticket(client, db_session, fake_slack):
    _bot_mode(db_session)
    _create(client)
    ticket = db_session.query(Ticket).one()
    db_session.refresh(ticket)
    event = {
        "type": "event_callback",
        "event": {
            "type": "message",
            "channel": ticket.slack_channel_id,
            "user": "U123",
            "text": "!resolu",
            "ts": "3000.0001",
            "thread_ts": ticket.slack_thread_ts,
        },
    }
    raw, headers = _signed(event)
    client.post("/api/integrations/slack/events", content=raw, headers=headers)
    db_session.expire_all()
    assert db_session.get(Ticket, ticket.id).status == "resolved"


def test_slack_delivery_failure_is_audited_not_raised(client, db_session, monkeypatch):
    _bot_mode(db_session)

    def boom(url, *, json, headers=None):
        return httpx.Response(200, json={"ok": False, "error": "invalid_auth"})

    monkeypatch.setattr(slack, "_http_post", boom)
    resp = _create(client)
    assert resp.status_code == 302
    assert db_session.query(Ticket).count() == 1
    row = db_session.query(AuditLog).filter_by(action="ticket.slack_delivery_failed").one()
    assert "invalid_auth" in json.dumps(row.details)


def test_slack_test_button(client, db_session, fake_slack):
    _bot_mode(db_session)
    resp = client.post(
        "/admin/tickets/settings/slack-test",
        data={"csrf_token": _csrf(client)},
        headers=ADMIN,
        follow_redirects=False,
    )
    assert resp.status_code == 302
    row = db_session.get(TicketingSettings, 1)
    db_session.refresh(row)
    assert row.slack_last_test_ok is True
    methods = [u.rsplit("/", 1)[-1] for u, _ in fake_slack.calls]
    assert methods == ["auth.test", "chat.postMessage"]


def test_verify_signature_unit():
    body = b'{"a":1}'
    now = 1_700_000_000
    sig = "v0=" + hmac.new(b"s3cr3t", b"v0:1700000000:" + body, hashlib.sha256).hexdigest()
    assert slack.verify_signature("s3cr3t", "1700000000", body, sig, now=now)
    assert not slack.verify_signature("s3cr3t", "1700000000", body + b" ", sig, now=now)
    assert not slack.verify_signature("s3cr3t", "1700000000", body, sig, now=now + 600)
    assert not slack.verify_signature("", "1700000000", body, sig, now=now)
