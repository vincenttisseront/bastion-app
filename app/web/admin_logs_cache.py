"""In-process caches for /admin/logs figures that do not need to be fresh per keystroke.

Every filter change on the Audit tab re-renders the page. Before these caches, each
render re-read the whole ``audit_logs`` table to recompute the integrity chain
(seconds once the table grows) and re-ran a few ``DISTINCT`` scans whose results
barely move. Values are cached per process and per engine (config DB vs Postgres
hot store), so a hot-store switch never serves the other store's figures.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Hashable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.audit import compute_integrity
from app.models import AuditLog

INTEGRITY_TTL_SECONDS = 300.0
CHOICES_TTL_SECONDS = 60.0

_MISS = object()


class _TTLCache:
    """Small thread-safe TTL map with single-flight computation per key."""

    def __init__(self) -> None:
        self._data: dict[Hashable, tuple[float, Any]] = {}
        self._lock = threading.Lock()
        self._key_locks: dict[Hashable, threading.Lock] = {}

    def peek(self, key: Hashable, max_age: float) -> Any:
        with self._lock:
            hit = self._data.get(key)
        if hit is None or time.monotonic() - hit[0] > max_age:
            return _MISS
        return hit[1]

    def get_or_compute(self, key: Hashable, max_age: float, compute: Callable[[], Any]) -> Any:
        value = self.peek(key, max_age)
        if value is not _MISS:
            return value
        with self._lock:
            key_lock = self._key_locks.setdefault(key, threading.Lock())
        # One computation per key: concurrent renders wait for it instead of
        # each running the same scan.
        with key_lock:
            value = self.peek(key, max_age)
            if value is not _MISS:
                return value
            value = compute()
            with self._lock:
                self._data[key] = (time.monotonic(), value)
            return value

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._key_locks.clear()


_integrity = _TTLCache()
_choices = _TTLCache()
_seeded_views: set[tuple[int, str]] = set()
_seeded_lock = threading.Lock()


def _audit_engine_key(db: Session) -> int:
    """Identity of the engine audit_logs is read from (hot store or config DB)."""
    return id(db.get_bind(mapper=AuditLog.__mapper__))


def _config_engine_key(db: Session) -> int:
    return id(db.get_bind())


def cached_integrity(db: Session) -> dict[str, Any] | None:
    """Last integrity result if still fresh — never touches the database."""
    value = _integrity.peek(_audit_engine_key(db), INTEGRITY_TTL_SECONDS)
    return None if value is _MISS else value


def get_integrity(db: Session) -> dict[str, Any]:
    """Integrity result, recomputed at most once per TTL (full scan of audit_logs)."""

    def _compute() -> dict[str, Any]:
        result = dict(compute_integrity(db))
        result["computed_at"] = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        return result

    return _integrity.get_or_compute(_audit_engine_key(db), INTEGRITY_TTL_SECONDS, _compute)


def cached_choice(db: Session, name: str, params: Hashable, compute: Callable[[], Any]) -> Any:
    """Short-lived cache for filter-independent lists / counters on audit_logs."""
    return _choices.get_or_compute(
        (_audit_engine_key(db), name, params), CHOICES_TTL_SECONDS, compute
    )


def system_views_seeded(db: Session, user_key: str) -> bool:
    with _seeded_lock:
        return (_config_engine_key(db), user_key) in _seeded_views


def mark_system_views_seeded(db: Session, user_key: str) -> None:
    with _seeded_lock:
        _seeded_views.add((_config_engine_key(db), user_key))


def reset_admin_logs_caches_for_tests() -> None:
    _integrity.clear()
    _choices.clear()
    with _seeded_lock:
        _seeded_views.clear()
