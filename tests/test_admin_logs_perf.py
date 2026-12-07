"""/admin/logs render cost: integrity off the page, bounded counts, cached lists."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

import app.web.admin_logs_cache as cache_mod
from app.models import AuditLog, SavedLogView
from app.web.admin_logs import _ensure_system_views
from app.web.admin_logs_query import list_admin_log_entries, list_admin_log_page

ADMIN_HEADERS = {"X-Email": "admin@example.com", "X-Groups": "portal-admins"}


def _seed(db: Session, n: int, *, actor: str = "alice@example.com", action: str = "login") -> None:
    now = datetime.now(UTC)
    db.add_all(
        AuditLog(
            actor=actor,
            action=action,
            target=f"t{i}",
            details={"i": i},
            created_at=now - timedelta(seconds=n - i),
        )
        for i in range(n)
    )
    db.commit()


@pytest.fixture
def integrity_calls(monkeypatch):
    calls: list[int] = []

    def fake(db):
        calls.append(1)
        return {"score": 100, "ok": True, "hash": "ab" * 32}

    monkeypatch.setattr(cache_mod, "compute_integrity", fake)
    return calls


def test_page_render_does_not_compute_integrity(client: TestClient, integrity_calls):
    resp = client.get("/admin/logs", headers=ADMIN_HEADERS)
    assert resp.status_code == 200
    assert integrity_calls == []
    assert 'data-integrity-pending="1"' in resp.text
    assert "calcul en cours" in resp.text


def test_integrity_endpoint_is_cached_and_feeds_the_page(client: TestClient, integrity_calls):
    first = client.get("/admin/logs/integrity", headers=ADMIN_HEADERS)
    second = client.get("/admin/logs/integrity", headers=ADMIN_HEADERS)
    assert first.status_code == second.status_code == 200
    body = first.json()
    assert body["ok"] is True and body["hash"] == "ab" * 32
    assert body["computed_at"].endswith("UTC")
    assert len(integrity_calls) == 1

    page = client.get("/admin/logs", headers=ADMIN_HEADERS)
    assert 'data-integrity-pending="0"' in page.text
    assert "abababababab…" in page.text
    assert len(integrity_calls) == 1


def test_integrity_endpoint_reports_outage(client: TestClient, monkeypatch):
    def down(db):
        raise OperationalError("SELECT 1", {}, Exception("hot store down"))

    monkeypatch.setattr(cache_mod, "compute_integrity", down)
    resp = client.get("/admin/logs/integrity", headers=ADMIN_HEADERS)
    assert resp.status_code == 503
    assert resp.json() == {"unavailable": True}


def test_integrity_endpoint_requires_admin(client: TestClient):
    resp = client.get(
        "/admin/logs/integrity",
        headers={"X-Email": "user@example.com", "X-Groups": "transfer-users"},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 403)


def test_integrity_recomputed_after_ttl(db_session: Session, integrity_calls, monkeypatch):
    cache_mod.get_integrity(db_session)
    cache_mod.get_integrity(db_session)
    assert len(integrity_calls) == 1
    monkeypatch.setattr(cache_mod, "INTEGRITY_TTL_SECONDS", -1.0)
    assert cache_mod.cached_integrity(db_session) is None
    cache_mod.get_integrity(db_session)
    assert len(integrity_calls) == 2


def test_substring_count_is_capped(db_session: Session):
    _seed(db_session, 30)
    entries, total, capped, _ = list_admin_log_page(
        db_session, q="alice", limit=5, count_cap=10
    )
    assert len(entries) == 5
    assert (total, capped) == (10, True)

    # Past the first page the cap is relative to the offset.
    _, total, capped, _ = list_admin_log_page(
        db_session, q="alice", limit=5, offset=10, count_cap=10
    )
    assert (total, capped) == (20, True)

    _, total, capped, _ = list_admin_log_page(
        db_session, q="alice", limit=5, count_cap=100
    )
    assert (total, capped) == (30, False)


def test_cap_ignored_without_substring_filter(db_session: Session):
    _seed(db_session, 30)
    _, total, capped, _ = list_admin_log_page(db_session, action="login", limit=5, count_cap=10)
    assert (total, capped) == (30, False)


def test_short_page_gives_exact_total(db_session: Session):
    _seed(db_session, 7)
    _, total, capped, _ = list_admin_log_page(db_session, q="alice", limit=5, offset=5, count_cap=1)
    assert (total, capped) == (7, False)
    # Past the end: falls back to a count rather than reporting the offset.
    entries, total, capped, _ = list_admin_log_page(
        db_session, q="alice", limit=5, offset=50, count_cap=1000
    )
    assert entries == [] and (total, capped) == (7, False)


def test_list_admin_log_entries_total_stays_exact(db_session: Session):
    _seed(db_session, 30)
    entries, total, choices = list_admin_log_entries(db_session, q="alice", limit=5)
    assert len(entries) == 5 and total == 30 and choices == ["login"]


def test_action_choices_cached_per_ttl(db_session: Session):
    _seed(db_session, 2)
    assert list_admin_log_entries(db_session)[2] == ["login"]
    _seed(db_session, 1, action="logout")
    assert list_admin_log_entries(db_session)[2] == ["login"]
    cache_mod.reset_admin_logs_caches_for_tests()
    assert list_admin_log_entries(db_session)[2] == ["login", "logout"]


def test_system_views_seeded_once(db_session: Session, monkeypatch):
    _ensure_system_views(db_session, "admin@example.com")
    assert cache_mod.system_views_seeded(db_session, "admin@example.com")

    def boom(*a, **kw):
        raise AssertionError("system views re-read after seeding")

    monkeypatch.setattr(db_session, "query", boom)
    _ensure_system_views(db_session, "admin@example.com")
    monkeypatch.undo()
    assert (
        db_session.query(SavedLogView).filter_by(user_email="admin@example.com").count() == 1
    )


def test_page_shows_capped_total(client: TestClient, db_session: Session, monkeypatch):
    import app.web.admin_logs as logs_mod

    monkeypatch.setattr(logs_mod, "_PAGE_SIZE", 5)
    monkeypatch.setattr(logs_mod, "_COUNT_CAP", 10)
    _seed(db_session, 30)
    resp = client.get("/admin/logs?q=alice", headers=ADMIN_HEADERS)
    assert resp.status_code == 200
    assert '<strong class="tabular">10+</strong>' in resp.text
    assert "1 / 2+" in resp.text
