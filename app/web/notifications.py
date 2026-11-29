"""Admin notification center — actionable feed for the topbar bell."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any
from urllib.parse import quote

from sqlalchemy.orm import Session

from app.audit import derive_severity, log_action
from app.i18n.catalog import t
from app.i18n.resolve import DEFAULT_LOCALE
from app.models import (
    AccessRequest,
    ActiveSyncDevice,
    AdminNotificationDismissal,
    AuditLog,
    PendingHost,
    PendingUser,
    RealmConfig,
    utcnow,
)

logger = logging.getLogger(__name__)

_DENIED_ACTIONS = (
    "access_denied_unknown_host",
    "access_denied_no_app",
    "access_denied_no_grant",
    "breakglass.login_denied_non_lan",
)

# Cap work: never full-scan audit_logs for a COUNT over 24h (SQLite can hang the UI).
_DENIED_FETCH_LIMIT = 50
_DENIED_DISPLAY_LIMIT = 5

SHORTCUTS: list[dict[str, str]] = [
    {
        "id": "logs",
        "label": "Logs",
        "href": "/admin/logs",
        "hint": "Audit métier & refus d'accès",
    },
    {
        "id": "domains",
        "label": "Domaines",
        "href": "/admin/pending-hosts",
        "hint": "Découverte d'hôtes inconnus",
    },
    {
        "id": "new-users",
        "label": "Nouveaux users",
        "href": "/admin/pending-users",
        "hint": "Premières connexions SSO",
    },
    {
        "id": "acme",
        "label": "ACME",
        "href": "/admin/acme#certificates",
        "hint": "Certificats Let's Encrypt",
    },
    {
        "id": "security",
        "label": "Sécurité",
        "href": "/admin/security",
        "hint": "bans, break-glass",
    },
    {
        "id": "health",
        "label": "Santé",
        "href": "/admin/health",
        "hint": "État des services",
    },
    {
        "id": "apps",
        "label": "Apps",
        "href": "/admin/apps",
        "hint": "Catalogue & modes d'accès",
    },
    {
        "id": "realms",
        "label": "Realms",
        "href": "/admin/realms",
        "hint": "OIDC / Keycloak",
    },
]


def _fmt_time(dt) -> str | None:
    if not dt:
        return None
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def _dismissal_map(db: Session, user_email: str | None) -> dict[str, str]:
    if not user_email:
        return {}
    rows = (
        db.query(AdminNotificationDismissal)
        .filter(AdminNotificationDismissal.user_email == user_email.strip().lower())
        .all()
    )
    return {r.item_id: (r.fingerprint or "") for r in rows}


def _set_fingerprint(prefix: str, keys: list[str]) -> str:
    """Stable fingerprint for an aggregate queue (order-independent).

    Hit counters and timestamps must *not* enter the fingerprint — otherwise
    every probe bump revives a dismissed notification and the badge never drops.
    """
    normalized = sorted({(k or "").strip().lower() for k in keys if (k or "").strip()})
    return f"{prefix}:" + ",".join(normalized)


def _is_dismissed(item: dict[str, Any], dismissed: dict[str, str]) -> bool:
    item_id = str(item.get("id") or "")
    if not item_id or item_id not in dismissed:
        return False
    stored = dismissed[item_id]
    current = str(item.get("fingerprint") or "")
    mode = str(item.get("dismiss_mode") or "exact")
    if mode == "watermark":
        # Dismissed while no newer event than the watermark at dismiss time.
        try:
            return int(current) <= int(stored)
        except (TypeError, ValueError):
            return stored == current
    return stored == current


def dismiss_notification(
    db: Session,
    *,
    user_email: str,
    item_id: str,
    fingerprint: str,
    actor: str,
) -> None:
    email = (user_email or "").strip().lower()
    iid = (item_id or "").strip()
    if not email or not iid:
        raise ValueError("item_id / user requis")
    fp = (fingerprint or "").strip()
    row = (
        db.query(AdminNotificationDismissal)
        .filter_by(user_email=email, item_id=iid)
        .first()
    )
    if row is None:
        row = AdminNotificationDismissal(
            user_email=email,
            item_id=iid,
            fingerprint=fp,
            dismissed_at=utcnow(),
        )
        db.add(row)
    else:
        row.fingerprint = fp
        row.dismissed_at = utcnow()
    db.commit()
    log_action(
        db,
        actor=actor,
        action="notification.dismissed",
        target=iid,
        details={"fingerprint": fp[:200]},
    )


def dismiss_all_notifications(
    db: Session,
    *,
    user_email: str,
    items: list[dict[str, Any]],
    actor: str,
) -> int:
    email = (user_email or "").strip().lower()
    if not email:
        return 0
    n = 0
    for it in items:
        iid = str(it.get("id") or "").strip()
        if not iid:
            continue
        fp = str(it.get("fingerprint") or "")
        row = (
            db.query(AdminNotificationDismissal)
            .filter_by(user_email=email, item_id=iid)
            .first()
        )
        if row is None:
            db.add(
                AdminNotificationDismissal(
                    user_email=email,
                    item_id=iid,
                    fingerprint=fp,
                    dismissed_at=utcnow(),
                )
            )
        else:
            row.fingerprint = fp
            row.dismissed_at = utcnow()
        n += 1
    db.commit()
    if n:
        log_action(
            db,
            actor=actor,
            action="notification.dismissed_all",
            target="notifications",
            details={"count": n},
        )
    return n


def build_notification_feed(
    db: Session,
    *,
    user_email: str | None = None,
    locale: str | None = None,
    refresh_pending_users: bool = True,
    include_denied_details: bool = True,
) -> dict[str, Any]:
    """Build badge count + actionable items for the notification panel."""
    loc = locale or DEFAULT_LOCALE
    items: list[dict[str, Any]] = []
    now = utcnow()
    since = now - timedelta(hours=24)

    from app.bastion.pending_host_service import (
        enabled_domain_names,
        hostname_is_managed,
        is_infra_discovery_probe,
        managed_domain_suffixes,
    )
    from app.portal_settings_service import ensure_portal_settings
    from app.setup_wizard_service import get_effective_portal_domain
    from app.sso_settings import get_settings

    settings = get_settings()
    portal_row = ensure_portal_settings(db, settings)
    suffixes = managed_domain_suffixes(
        portal_domain=get_effective_portal_domain(db, settings),
        extra_raw=getattr(portal_row, "managed_domain_suffixes", None),
        domains=enabled_domain_names(db),
    )
    pending_q = db.query(PendingHost).filter(PendingHost.status == "pending")
    pending_rows = []
    for r in pending_q.order_by(PendingHost.last_seen_at.desc()).limit(400).all():
        if is_infra_discovery_probe(r.hostname):
            continue
        if suffixes and not hostname_is_managed(r.hostname, suffixes):
            continue
        pending_rows.append(r)
        if len(pending_rows) >= 200:
            break
    pending_count = len(pending_rows)
    if pending_count:
        latest = pending_rows[0]
        sample = ""
        if latest:
            sample = latest.hostname
            if latest.last_uri:
                sample = f"{latest.hostname}{latest.last_uri}"
        items.append(
            {
                "id": "pending-hosts",
                "fingerprint": _set_fingerprint(
                    "hosts", [r.hostname or "" for r in pending_rows]
                ),
                "dismiss_mode": "set",
                "severity": "warn",
                "category": "discovery",
                "title": (
                    t("{n} domaine en attente", loc, n=pending_count)
                    if pending_count == 1
                    else t("{n} domaines en attente", loc, n=pending_count)
                ),
                "body": (
                    t("Dernier vu : {sample}", loc, sample=sample)
                    if sample
                    else t("Hôtes inconnus à approuver ou rejeter", loc)
                ),
                "href": "/admin/pending-hosts?status=pending",
                "time": _fmt_time(latest.last_seen_at) if latest else None,
                "count": pending_count,
                "counts_for_badge": True,
                "dismissible": True,
            }
        )

    from app.web.pending_user_service import discover_recent_first_logins

    if refresh_pending_users:
        try:
            discover_recent_first_logins(db)
            db.commit()
        except Exception:
            logger.exception("First-login discovery failed; pending users may be stale")
            db.rollback()

    pending_user_rows = (
        db.query(PendingUser)
        .filter(PendingUser.status == "pending")
        .order_by(PendingUser.last_seen_at.desc())
        .limit(200)
        .all()
    )
    pending_user_count = len(pending_user_rows)
    if pending_user_count:
        latest_u = pending_user_rows[0]
        items.append(
            {
                "id": "pending-users",
                "fingerprint": _set_fingerprint(
                    "users", [r.user_email or "" for r in pending_user_rows]
                ),
                "dismiss_mode": "set",
                "severity": "info",
                "category": "identity",
                "title": (
                    t("{n} nouvelle connexion", loc, n=pending_user_count)
                    if pending_user_count == 1
                    else t("{n} nouvelles connexions", loc, n=pending_user_count)
                ),
                "body": (
                    t("Dernier : {email}", loc, email=latest_u.user_email)
                    if latest_u.user_email
                    else t("Utilisateurs SSO à valider", loc)
                ),
                "href": "/admin/pending-users?status=pending",
                "time": _fmt_time(latest_u.last_seen_at) if latest_u else None,
                "count": pending_user_count,
                "counts_for_badge": True,
                "dismissible": True,
            }
        )

    pending_device_rows = (
        db.query(ActiveSyncDevice)
        .filter(ActiveSyncDevice.status == "pending")
        .order_by(ActiveSyncDevice.last_seen_at.desc())
        .limit(200)
        .all()
    )
    pending_device_count = len(pending_device_rows)
    if pending_device_count:
        latest_d = pending_device_rows[0]
        items.append(
            {
                "id": "pending-devices",
                "fingerprint": _set_fingerprint(
                    "devices",
                    [f"{r.user_key or ''}|{r.device_id or ''}" for r in pending_device_rows],
                ),
                "dismiss_mode": "set",
                "severity": "info",
                "category": "identity",
                "title": (
                    t("{n} appareil en attente", loc, n=pending_device_count)
                    if pending_device_count == 1
                    else t("{n} appareils en attente", loc, n=pending_device_count)
                ),
                "body": (
                    t("Dernier : {key}", loc, key=latest_d.user_key)
                    if latest_d.user_key
                    else t("Clients ActiveSync à approuver", loc)
                ),
                "href": "/admin/pending-devices?status=pending",
                "time": _fmt_time(latest_d.last_seen_at) if latest_d else None,
                "count": pending_device_count,
                "counts_for_badge": True,
                "dismissible": True,
            }
        )

    access_rows = (
        db.query(AccessRequest)
        .filter(AccessRequest.status == "pending")
        .order_by(AccessRequest.created_at.desc())
        .limit(200)
        .all()
    )
    access_count = len(access_rows)
    if access_count:
        latest_ar = access_rows[0]
        items.append(
            {
                "id": "access-requests",
                "fingerprint": _set_fingerprint(
                    "access",
                    [str(r.id) for r in access_rows if r.id is not None],
                ),
                "dismiss_mode": "set",
                "severity": "info",
                "category": "identity",
                "title": (
                    t("{n} demande d'accès", loc, n=access_count)
                    if access_count == 1
                    else t("{n} demandes d'accès", loc, n=access_count)
                ),
                "body": (
                    t(
                        "Dernier : {username} ({email})",
                        loc,
                        username=latest_ar.username,
                        email=latest_ar.email,
                    )
                    if latest_ar.username
                    else t("Demandes publiques à approuver", loc)
                ),
                "href": "/admin/access-requests?status=pending",
                "time": _fmt_time(latest_ar.created_at) if latest_ar else None,
                "count": access_count,
                "counts_for_badge": True,
                "dismissible": True,
            }
        )

    denied_rows = (
        db.query(AuditLog)
        .filter(
            AuditLog.action.in_(_DENIED_ACTIONS),
            AuditLog.created_at >= since,
        )
        .order_by(AuditLog.created_at.desc())
        .limit(_DENIED_FETCH_LIMIT)
        .all()
    )
    denied_total = len(denied_rows)
    denied_capped = denied_total >= _DENIED_FETCH_LIMIT
    if denied_total:
        last = denied_rows[0]
        last_bits: list[str] = []
        if last.target:
            last_bits.append(str(last.target))
        uri = (last.details or {}).get("uri") if isinstance(last.details, dict) else None
        if uri:
            last_bits.append(str(uri))
        title_count = f"{denied_total}{'+' if denied_capped else ''}"
        items.append(
            {
                "id": "access-denied-summary",
                # Watermark: stay dismissed until a newer denial appears.
                "fingerprint": str(int(last.id)),
                "dismiss_mode": "watermark",
                "severity": "error",
                "category": "security",
                "title": t(
                    "{count} accès refusés (24 h)",
                    loc,
                    count=title_count,
                ),
                "body": (
                    t("Dernier : {bits}", loc, bits=" ".join(last_bits))
                    if last_bits
                    else t("Voir les journaux d'accès refusés", loc)
                ),
                "href": "/admin/logs?status=error",
                "time": _fmt_time(last.created_at),
                "count": denied_total,
                "counts_for_badge": True,
                "dismissible": True,
            }
        )
        if include_denied_details:
            for row in denied_rows[:_DENIED_DISPLAY_LIMIT]:
                details = row.details if isinstance(row.details, dict) else {}
                uri = details.get("uri") or ""
                body_parts = [p for p in (row.target, uri) if p]
                items.append(
                    {
                        "id": f"audit-{row.id}",
                        "fingerprint": str(row.id),
                        "dismiss_mode": "exact",
                        "severity": derive_severity(row.action),
                        "category": "security",
                        "title": row.action,
                        "body": " · ".join(str(p) for p in body_parts)
                        or (row.actor or ""),
                        "href": (
                            f"/admin/logs?q={quote(str(row.action or ''), safe='')}"
                            "&status=error"
                        ),
                        "time": _fmt_time(row.created_at),
                        "count": 1,
                        "counts_for_badge": False,
                        "dismissible": True,
                    }
                )

    try:
        from app.acme.certificate_domain_service import (
            domains_needing_attention,
            sync_certificate_domains_from_manifest,
        )

        sync_certificate_domains_from_manifest(db, settings)
        acme_due = domains_needing_attention(db)
        if acme_due:
            worst = "error"
            for row in acme_due:
                if row.status in ("expired", "failed"):
                    worst = "error"
                    break
                if row.status == "pending":
                    worst = "warn"
                elif worst != "error":
                    worst = "warn"
            sample = acme_due[0].domain
            items.append(
                {
                    "id": "acme",
                    "fingerprint": _set_fingerprint(
                        "acme",
                        [
                            f"{r.domain}|{r.status}|{r.valid_until}"
                            for r in acme_due
                        ],
                    ),
                    "dismiss_mode": "set",
                    "severity": worst,
                    "category": "config",
                    "title": (
                        t("{n} certificat à traiter", loc, n=len(acme_due))
                        if len(acme_due) == 1
                        else t("{n} certificats à traiter", loc, n=len(acme_due))
                    ),
                    "body": t(
                        "Expire ≤30j / manquant / échec — ex. {sample}",
                        loc,
                        sample=sample,
                    ),
                    "href": "/admin/acme#certificates",
                    "time": None,
                    "count": len(acme_due),
                    "counts_for_badge": True,
                    "dismissible": True,
                }
            )
    except Exception:
        logger.exception("ACME certificate freshness poll failed")

    bad_realms = (
        db.query(RealmConfig)
        .filter(
            RealmConfig.enabled == True,  # noqa: E712
            RealmConfig.last_test_status.isnot(None),
            RealmConfig.last_test_status != "ok",
        )
        .order_by(RealmConfig.slug.asc())
        .limit(5)
        .all()
    )
    for realm in bad_realms:
        items.append(
            {
                "id": f"realm-{realm.slug}",
                "fingerprint": f"{realm.slug}|{realm.last_test_status}",
                "dismiss_mode": "exact",
                "severity": "warn",
                "category": "config",
                "title": t(
                    "Realm « {slug} » — test OIDC KO",
                    loc,
                    slug=realm.slug,
                ),
                "body": t(
                    "Statut : {status}",
                    loc,
                    status=realm.last_test_status,
                ),
                "href": "/admin/realms",
                "time": None,
                "count": 1,
                "counts_for_badge": True,
                "dismissible": True,
            }
        )

    dismissed = _dismissal_map(db, user_email)
    visible = [i for i in items if not _is_dismissed(i, dismissed)]
    badge = sum(1 for i in visible if i.get("counts_for_badge"))

    shortcuts = [
        {
            **sc,
            "label": t(sc["label"], loc),
            "hint": t(sc["hint"], loc),
        }
        for sc in SHORTCUTS
    ]

    return {
        "count": int(badge),
        "items": visible,
        "shortcuts": shortcuts,
        "generated_at": _fmt_time(now),
    }
