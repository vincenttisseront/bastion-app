"""Group-scoped vault credentials — shared Crush/robotic login per RBAC group."""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy.orm import Session, joinedload

from app.audit import log_action
from app.models import (
    GroupAppCredential,
    GroupAppCredentialExclusion,
    utcnow,
)
from app.rbac.group_lookup import resolve_rbac_groups
from app.secret_crypto import (
    encrypt_secret,
    encryption_config_error,
    encryption_configured,
)
from app.sso_settings import Settings
from app.vault.app_credential_service import EncryptionNotConfiguredError, VaultError


def _require_encryption(settings: Settings) -> None:
    if not encryption_configured(settings):
        raise EncryptionNotConfiguredError(encryption_config_error())


def list_group_credentials(
    db: Session,
    rbac_group_id: int,
) -> list[GroupAppCredential]:
    return (
        db.query(GroupAppCredential)
        .options(joinedload(GroupAppCredential.exclusions))
        .filter_by(rbac_group_id=rbac_group_id)
        .order_by(GroupAppCredential.app_slug)
        .all()
    )


def get_group_credential(
    db: Session,
    credential_id: int,
) -> GroupAppCredential | None:
    return (
        db.query(GroupAppCredential)
        .options(joinedload(GroupAppCredential.exclusions))
        .filter_by(id=credential_id)
        .first()
    )


def set_group_credential(
    db: Session,
    *,
    rbac_group_id: int,
    app_slug: str,
    robotic_username: str,
    plain_password: str | None,
    settings: Settings,
    priority: int = 100,
    actor: str = "system",
    ip_address: str | None = None,
) -> GroupAppCredential:
    """Create or update the group shared credential for one app.

    On update, an empty ``plain_password`` keeps the existing ciphertext.
    """
    _require_encryption(settings)
    slug = (app_slug or "").strip()
    username = (robotic_username or "").strip()
    password = (plain_password or "").strip()
    if not slug:
        raise VaultError("Application requise")
    if not username:
        raise VaultError("Nom d'utilisateur robotic requis")

    now = utcnow()
    cred = (
        db.query(GroupAppCredential)
        .filter_by(rbac_group_id=rbac_group_id, app_slug=slug)
        .first()
    )
    if cred is None:
        if not password:
            raise VaultError("Mot de passe requis")
        ciphertext = encrypt_secret(password, settings)
        cred = GroupAppCredential(
            rbac_group_id=rbac_group_id,
            app_slug=slug,
            robotic_username=username,
            encrypted_password=ciphertext,
            priority=int(priority),
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        db.add(cred)
    else:
        cred.robotic_username = username
        cred.priority = int(priority)
        cred.is_active = True
        cred.updated_at = now
        if password:
            cred.encrypted_password = encrypt_secret(password, settings)
            cred.rotated_at = now
    db.commit()
    db.refresh(cred)
    log_action(
        db,
        actor=actor,
        action="credential.group.set",
        target=f"group:{rbac_group_id}/app:{slug}",
        details={
            "rbac_group_id": rbac_group_id,
            "app_slug": slug,
            "robotic_username": username,
            "priority": int(priority),
            "password_rotated": bool(password),
        },
        ip_address=ip_address,
    )
    return cred


def delete_group_credential(
    db: Session,
    credential_id: int,
    *,
    actor: str = "system",
    ip_address: str | None = None,
) -> bool:
    cred = get_group_credential(db, credential_id)
    if cred is None:
        return False
    details = {
        "rbac_group_id": cred.rbac_group_id,
        "app_slug": cred.app_slug,
        "credential_id": cred.id,
    }
    db.delete(cred)
    db.commit()
    log_action(
        db,
        actor=actor,
        action="credential.group.delete",
        target=f"group:{details['rbac_group_id']}/app:{details['app_slug']}",
        details=details,
        ip_address=ip_address,
    )
    return True


def add_group_credential_exclusion(
    db: Session,
    credential_id: int,
    keycloak_user_id: str,
    *,
    actor: str = "system",
    ip_address: str | None = None,
) -> GroupAppCredentialExclusion:
    cred = get_group_credential(db, credential_id)
    if cred is None:
        raise VaultError("Compte groupe introuvable")
    uid = (keycloak_user_id or "").strip()
    if not uid:
        raise VaultError("Utilisateur Keycloak requis")
    existing = (
        db.query(GroupAppCredentialExclusion)
        .filter_by(group_app_credential_id=cred.id, keycloak_user_id=uid)
        .first()
    )
    if existing is not None:
        return existing
    row = GroupAppCredentialExclusion(
        group_app_credential_id=cred.id,
        keycloak_user_id=uid,
        created_at=utcnow(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    log_action(
        db,
        actor=actor,
        action="credential.group.exclusion_add",
        target=f"group:{cred.rbac_group_id}/app:{cred.app_slug}",
        details={
            "credential_id": cred.id,
            "keycloak_user_id": uid,
            "app_slug": cred.app_slug,
        },
        ip_address=ip_address,
    )
    return row


def remove_group_credential_exclusion(
    db: Session,
    credential_id: int,
    keycloak_user_id: str,
    *,
    actor: str = "system",
    ip_address: str | None = None,
) -> bool:
    uid = (keycloak_user_id or "").strip()
    row = (
        db.query(GroupAppCredentialExclusion)
        .filter_by(group_app_credential_id=credential_id, keycloak_user_id=uid)
        .first()
    )
    if row is None:
        return False
    cred = get_group_credential(db, credential_id)
    db.delete(row)
    db.commit()
    log_action(
        db,
        actor=actor,
        action="credential.group.exclusion_remove",
        target=(
            f"group:{cred.rbac_group_id}/app:{cred.app_slug}"
            if cred
            else f"credential:{credential_id}"
        ),
        details={
            "credential_id": credential_id,
            "keycloak_user_id": uid,
            "app_slug": cred.app_slug if cred else None,
        },
        ip_address=ip_address,
    )
    return True


def _group_credential_candidates(
    db: Session,
    *,
    app_slug: str,
    keycloak_user_id: str | None,
    group_names: Sequence[str] | None,
    realm_slug: str | None,
) -> tuple[list[GroupAppCredential], bool]:
    """Return ``(usable, any_candidate)`` for this user/app.

    ``usable`` holds the active group credentials the user is not excluded from,
    highest priority first (then lowest id). ``any_candidate`` is True when at
    least one of the user's groups has an active credential for the app.
    """
    if not keycloak_user_id:
        return [], False

    groups = resolve_rbac_groups(db, realm_slug=realm_slug, group_names=group_names)
    if not groups:
        return [], False
    group_ids = [g.id for g in groups]

    candidates = (
        db.query(GroupAppCredential)
        .options(
            joinedload(GroupAppCredential.exclusions),
            joinedload(GroupAppCredential.rbac_group),
        )
        .filter(
            GroupAppCredential.app_slug == app_slug,
            GroupAppCredential.rbac_group_id.in_(group_ids),
            GroupAppCredential.is_active.is_(True),
        )
        .all()
    )
    if not candidates:
        return [], False

    uid = keycloak_user_id.strip()
    usable = [
        cred
        for cred in candidates
        if uid not in {e.keycloak_user_id for e in (cred.exclusions or [])}
    ]
    usable.sort(key=lambda c: (-int(c.priority or 0), int(c.id or 0)))
    return usable, True


def list_group_credential_choices(
    db: Session,
    *,
    app_slug: str,
    keycloak_user_id: str | None,
    group_names: Sequence[str] | None,
    realm_slug: str | None = None,
) -> list[GroupAppCredential]:
    """Group shared credentials this user may open the app with (priority order).

    A user in several companies (groups) that each hold a shared account for the
    same app gets one entry per group: the portal lets them pick which to use.
    """
    usable, _ = _group_credential_candidates(
        db,
        app_slug=app_slug,
        keycloak_user_id=keycloak_user_id,
        group_names=group_names,
        realm_slug=realm_slug,
    )
    return usable


def resolve_group_credential_for_user(
    db: Session,
    *,
    app_slug: str,
    keycloak_user_id: str | None,
    group_names: Sequence[str] | None,
    realm_slug: str | None = None,
    preferred_credential_id: int | None = None,
) -> tuple[GroupAppCredential | None, bool]:
    """Pick the group shared credential for this user/app.

    Returns ``(credential, excluded_without_fallback)``.

    - ``(cred, False)`` — use this group credential
    - ``(None, True)`` — user is a member of a group that has a credential for
      this app but is excluded from every applicable one → block (no app shared)
    - ``(None, False)`` — no group credential applies → fall through to app shared

    ``preferred_credential_id`` (the account the user picked in the portal) wins
    over priority, but only when it is one of the user's own usable credentials;
    any other id is ignored, so it can never reach another group's account.
    """
    usable, any_candidate = _group_credential_candidates(
        db,
        app_slug=app_slug,
        keycloak_user_id=keycloak_user_id,
        group_names=group_names,
        realm_slug=realm_slug,
    )
    if usable:
        if preferred_credential_id is not None:
            for cred in usable:
                if cred.id == preferred_credential_id:
                    return cred, False
        return usable[0], False

    # At least one group credential exists for this user's groups, but the user
    # is excluded from all of them → do not fall back to app-wide shared.
    return None, any_candidate


__all__ = [
    "list_group_credentials",
    "get_group_credential",
    "set_group_credential",
    "delete_group_credential",
    "add_group_credential_exclusion",
    "remove_group_credential_exclusion",
    "list_group_credential_choices",
    "resolve_group_credential_for_user",
]
