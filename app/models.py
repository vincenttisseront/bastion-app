"""SQLAlchemy models for the SSO portal catalogue and admin."""

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import declarative_base, relationship
from sqlalchemy.types import TypeDecorator

Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Timezone-aware UTC datetimes on every backend.

    SQLite drops tzinfo on storage and returns naive values while Postgres (hot
    store) returns aware ones; normalising here keeps both comparable with
    ``utcnow()``. Naive inputs are taken as UTC.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):  # noqa: ANN001
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def process_result_value(self, value, dialect):  # noqa: ANN001
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


_FK_REALM_CONFIGS_ID = "realm_configs.id"
_FK_APPS_ID = "apps.id"
_REL_ALL_DELETE_ORPHAN = "all, delete-orphan"
_FK_RBAC_GROUPS_ID = "rbac_groups.id"
_FK_APPS_SLUG = "apps.slug"
_FK_FILE_FOLDERS_ID = "file_folders.id"
_FK_FILE_RESOURCES_ID = "file_resources.id"
_FK_RBAC_ROLES_ID = "rbac_roles.id"


class RevocationMixin:
    """Admin revocation of a session registry row (jti / anchor)."""

    revoked = Column(Boolean, nullable=False, default=False)
    revoked_at = Column(UTCDateTime, nullable=True)
    revoked_by = Column(String, nullable=True)
    revoked_reason = Column(String, nullable=True)


class IdentityBindingMixin:
    """Login anchor vs latest sighting, used to detect a stolen session cookie."""

    first_ip_subnet = Column(String, nullable=True)
    first_fingerprint_hash = Column(String, nullable=True)
    last_ip_subnet = Column(String, nullable=True)
    last_fingerprint_hash = Column(String, nullable=True)


class VaultCredentialMixin:
    """Fernet-encrypted robotic credential shared by the app / user / group vaults."""

    robotic_username = Column(String, nullable=False)
    encrypted_password = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)
    rotated_at = Column(UTCDateTime, nullable=True)


def subject_exclusive_check(name: str) -> CheckConstraint:
    """Exactly one of group / user identifies the subject of a grant-like row."""
    return CheckConstraint(
        "(subject_type = 'group' AND rbac_group_id IS NOT NULL AND keycloak_user_id IS NULL) OR "
        "(subject_type = 'user' AND keycloak_user_id IS NOT NULL AND rbac_group_id IS NULL)",
        name=name,
    )


# AccessGrant.resource_type → the only target column allowed to be set.
ACCESS_GRANT_TARGET_COLUMNS: dict[str, str] = {
    "application": "application_id",
    "system_role": "system_role",
    "rbac_role": "rbac_role_id",
    "file": "file_id",
    "folder": "folder_id",
}


def _access_grant_resource_exclusive_sql() -> str:
    clauses = []
    for resource_type, column in ACCESS_GRANT_TARGET_COLUMNS.items():
        others = " AND ".join(
            f"{other} IS NULL" for other in ACCESS_GRANT_TARGET_COLUMNS.values() if other != column
        )
        clauses.append(f"(resource_type = '{resource_type}' AND {column} IS NOT NULL AND {others})")
    return " OR ".join(clauses)


class App(Base):
    """Application registered in the catalogue."""

    __tablename__ = "apps"

    id = Column(Integer, primary_key=True)
    slug = Column(String, unique=True, nullable=False, index=True)
    label = Column(String, nullable=False)
    upstream_url = Column(String, nullable=False)
    realm_slug = Column(String, nullable=True)
    access_mode = Column(String, default="sso_gate", nullable=False)
    public_fqdn = Column(String, nullable=True)
    # JSON list of extra FQDNs answering 301 → https://{public_fqdn} (proxy modes).
    redirect_fqdns = Column(Text, nullable=True)
    auth_mode =Column(String, default="sso", nullable=False)
    # When auth_mode=sso: trusted_headers | app_oidc (how the target consumes SSO).
    sso_bridge = Column(String, default="trusted_headers", nullable=False)
    robotic_driver = Column(String, nullable=True)
    # Account provisioning driver (None = SSO only, no local account pushed).
    # V1 values: "crushftp" | "generic" (explicit no-op). See app/bastion/drivers/registry.py.
    provisioning_driver = Column(String, nullable=True)
    # CrushFTP Admin API (Basic Auth) — shared per app, DISTINCT from AppCredential vault
    # (per-end-user robotic credentials). See creation-comptes §13.
    crushftp_admin_base_url = Column(String, nullable=True)
    crushftp_admin_server_group = Column(String, nullable=True)  # default "MainUsers" in driver
    crushftp_admin_username = Column(String, nullable=True)
    crushftp_admin_password_encrypted = Column(Text, nullable=True)
    # Physical root for company folders (e.g. /crush_data/COMPANY) → FILE://…/SOCIETE/
    crushftp_vfs_base_path = Column(String, nullable=True)
    login_form_url = Column(String, nullable=True)
    login_username_field = Column(String, default="username", nullable=False)
    login_password_field = Column(String, default="password", nullable=False)
    login_extra_fields = Column(Text, nullable=True)
    login_http_method = Column(String, default="POST", nullable=False)
    credential_mode = Column(String, default="shared", nullable=False)
    # identite_utilisateur: "email" (UPN) or "username" (short preferred_username)
    identity_format = Column(String, default="email", nullable=False)
    # identite_utilisateur: keep the typed password for the portal session
    # (encrypted, key split with the browser — see IdentityPasswordCache).
    identity_password_session_cache = Column(Boolean, default=False, nullable=False)
    # Target session cookies: host_only (default) or wide_domain (opt-in parent Domain)
    injected_cookie_scope = Column(String, default="host_only", nullable=False)
    # Mobile messaging (EAS): allow ActiveSync/Autodiscover without browser SSO redirect
    allow_activesync = Column(Boolean, default=False, nullable=False)
    # EAS per-device gate: only approved devices sync. Meaningless without allow_activesync.
    activesync_device_control = Column(Boolean, default=False, nullable=False)
    activesync_device_control_enabled_at = Column(UTCDateTime, nullable=True)
    # Only a portal admin may approve a new device (owners can still refuse/revoke).
    activesync_admin_approval_only = Column(Boolean, default=False, nullable=False)
    # Machine-to-machine on subdomain_proxy (declarative — no product-name heuristics).
    # Basic/Bearer: same URL as browser SSO; upstream validates the credential.
    m2m_accept_basic = Column(Boolean, default=False, nullable=False)
    m2m_accept_bearer = Column(Boolean, default=False, nullable=False)
    # JSON list of path prefixes/exacts that skip portal SSO (webhooks, agent APIs).
    m2m_bypass_paths = Column(Text, nullable=True)
    # Long proxy timeouts + WebSocket upgrade headers on m2m_bypass_paths locations.
    m2m_bypass_long_timeout = Column(Boolean, default=False, nullable=False)
    # Declarative SSO gate on public_proxy (JSON list of path prefixes/exacts that
    # require portal SSO — e.g. a showcase site's /admin — while the rest of the
    # vhost stays public). Meaningless outside access_mode=public_proxy.
    sso_gated_paths = Column(Text, nullable=True)
    # Source-IP allowlist local to this app (one "IP/CIDR  # comment" per line),
    # added to the assigned IpGroup entries. Both empty = not filtered.
    ip_allowlist = Column(Text, nullable=True)
    # Shared secret forwarded as X-Bastion-Secret on sso_gated_paths locations only —
    # lets the upstream additionally verify the X-Auth-* headers came through bastion.
    # Optional (upstream may skip the check); encrypted Fernet, same convention as
    # crushftp_admin_password_encrypted above.
    sso_gated_secret_encrypted = Column(Text, nullable=True)
    # Verify upstream TLS cert from bastion (robotic httpx + nginx). Off for LAN/self-signed.
    upstream_tls_verify = Column(Boolean, default=False, nullable=False)
    healthcheck_url = Column(String, nullable=True)
    enabled = Column(Boolean, default=True, nullable=False)
    tile_icon = Column(String, nullable=True)
    description = Column(String(140), nullable=True)
    logo_path = Column(String, nullable=True)  # filename under PORTAL_DATA_DIR/uploads/app-logos/
    last_probe_status = Column(String, nullable=True)
    last_probe_http_code = Column(Integer, nullable=True)
    last_probe_latency_ms = Column(Integer, nullable=True)
    last_probe_at = Column(UTCDateTime, nullable=True)
    last_probe_error = Column(String, nullable=True)
    probe_enabled = Column(Boolean, default=True, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)

    credentials = relationship(
        "AppCredential",
        back_populates="app",
        cascade=_REL_ALL_DELETE_ORPHAN,
        foreign_keys="AppCredential.app_slug",
    )
    ip_groups = relationship(
        "IpGroup", secondary="app_ip_groups", back_populates="apps"
    )


app_ip_groups = Table(
    "app_ip_groups",
    Base.metadata,
    Column(
        "application_id",
        Integer,
        ForeignKey("apps.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "ip_group_id",
        Integer,
        ForeignKey("ip_groups.id", ondelete="RESTRICT"),
        primary_key=True,
    ),
)


class IpGroup(Base):
    """Named set of source IPs/CIDRs, assignable to several applications."""

    __tablename__ = "ip_groups"

    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False)
    description = Column(String(200), nullable=True)
    entries = Column(Text, nullable=False)  # one "IP/CIDR  # comment" per line
    created_at = Column(UTCDateTime, default=utcnow)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)

    apps = relationship("App", secondary="app_ip_groups", back_populates="ip_groups")


class RBACGroup(Base):
    """Keycloak RBAC group (e.g. admins, transfer-users)."""

    __tablename__ = "rbac_groups"

    id = Column(Integer, primary_key=True)
    # Display name (Keycloak group name for synced groups).
    name = Column(String, nullable=False, index=True)
    # Legacy/manual linkage (backward compatibility).
    realm_slug = Column(String, nullable=True)

    # Multi-realm Keycloak sync fields.
    realm_id = Column(Integer, ForeignKey(_FK_REALM_CONFIGS_ID), nullable=True, index=True)
    keycloak_group_id = Column(String, nullable=True, index=True)
    path = Column(String, nullable=True)
    member_count = Column(Integer, nullable=True)
    synced_at = Column(UTCDateTime, nullable=True)
    # Optional UI metadata (RBAC UI v2 — Stitch alignment).
    group_tag = Column(String, nullable=True)  # e.g. Critical Access, Audit-Only
    description = Column(String, nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "realm_id",
            "keycloak_group_id",
            name="uq_realm_kc_group",
        ),
    )

    access_grants = relationship(
        "AccessGrant",
        back_populates="rbac_group",
        foreign_keys="AccessGrant.rbac_group_id",
    )


class PermissionModule(Base):
    """Internal Bastion Pro module for governance RBAC (not catalogue apps)."""

    __tablename__ = "permission_modules"

    id = Column(Integer, primary_key=True)
    key = Column(String, unique=True, nullable=False, index=True)
    label = Column(String, nullable=False)
    description = Column(String, nullable=True)
    icon = Column(String, nullable=True)
    sort_order = Column(Integer, default=0, nullable=False)


class RbacRole(Base):
    """Named role governing internal Bastion Pro module permissions."""

    __tablename__ = "rbac_roles"

    id = Column(Integer, primary_key=True)
    name = Column(String, unique=True, nullable=False, index=True)
    inherits_from_id = Column(Integer, ForeignKey(_FK_RBAC_ROLES_ID), nullable=True)
    is_critical = Column(Boolean, default=False, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)

    inherits_from = relationship("RbacRole", remote_side=[id], uselist=False)
    permissions = relationship(
        "RolePermission",
        back_populates="role",
        cascade=_REL_ALL_DELETE_ORPHAN,
        foreign_keys="RolePermission.role_id",
    )


class RolePermission(Base):
    """Per-module CRUD/execute flags for an RbacRole."""

    __tablename__ = "role_permissions"

    id = Column(Integer, primary_key=True)
    role_id = Column(Integer, ForeignKey(_FK_RBAC_ROLES_ID), nullable=False, index=True)
    module_id = Column(
        Integer, ForeignKey("permission_modules.id"), nullable=False, index=True
    )
    can_read = Column(Boolean, default=False, nullable=False)
    can_write = Column(Boolean, default=False, nullable=False)
    can_delete = Column(Boolean, default=False, nullable=False)
    can_execute = Column(Boolean, default=False, nullable=False)
    locked = Column(Boolean, default=False, nullable=False)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)

    role = relationship("RbacRole", back_populates="permissions", foreign_keys=[role_id])
    module = relationship("PermissionModule", foreign_keys=[module_id])

    __table_args__ = (
        UniqueConstraint("role_id", "module_id", name="uq_role_module"),
    )


class AccessGrant(Base):
    """RBAC grant — group or user subject → application, system_role, rbac_role, file, or folder."""

    __tablename__ = "access_grants"

    id = Column(Integer, primary_key=True)
    subject_type = Column(String, nullable=False)  # group | user
    rbac_group_id = Column(Integer, ForeignKey(_FK_RBAC_GROUPS_ID), nullable=True)
    keycloak_user_id = Column(String, nullable=True)
    user_display_cache = Column(String, nullable=True)

    resource_type = Column(String, nullable=False)  # application | system_role | rbac_role | file | folder
    application_id = Column(Integer, ForeignKey(_FK_APPS_ID), nullable=True)
    system_role = Column(String, nullable=True)
    rbac_role_id = Column(Integer, ForeignKey(_FK_RBAC_ROLES_ID), nullable=True)
    file_id = Column(Integer, ForeignKey(_FK_FILE_RESOURCES_ID), nullable=True)
    folder_id = Column(Integer, ForeignKey(_FK_FILE_FOLDERS_ID), nullable=True)

    access_level = Column(String, default="view", nullable=False)
    granted_at = Column(UTCDateTime, default=utcnow)
    granted_by = Column(String, nullable=False)

    rbac_group = relationship(
        "RBACGroup",
        back_populates="access_grants",
        foreign_keys=[rbac_group_id],
    )
    application = relationship("App", foreign_keys=[application_id])
    rbac_role = relationship("RbacRole", foreign_keys=[rbac_role_id])
    file_resource = relationship("FileResource", foreign_keys=[file_id])
    folder = relationship("FileFolder", foreign_keys=[folder_id])

    __table_args__ = (
        subject_exclusive_check("ck_access_grant_subject_exclusive"),
        CheckConstraint(
            _access_grant_resource_exclusive_sql(),
            name="ck_access_grant_resource_exclusive",
        ),
    )


class FileFolder(Base):
    """Folder node in the CrushFTP-style file browser tree."""

    __tablename__ = "file_folders"

    id = Column(Integer, primary_key=True)
    parent_folder_id = Column(
        Integer, ForeignKey(_FK_FILE_FOLDERS_ID, ondelete="CASCADE"), nullable=True, index=True
    )
    name = Column(String, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow)
    created_by = Column(String, nullable=False)

    parent = relationship("FileFolder", remote_side=[id], backref="children")

    __table_args__ = (
        UniqueConstraint("parent_folder_id", "name", name="uq_folder_name_per_parent"),
    )


class FileResource(Base):
    """File identity within a folder — access via AccessGrant(file|folder) with inheritance."""

    __tablename__ = "file_resources"

    id = Column(Integer, primary_key=True)
    folder_id = Column(
        Integer, ForeignKey(_FK_FILE_FOLDERS_ID, ondelete="SET NULL"), nullable=True, index=True
    )
    slug = Column(String, unique=True, nullable=False, index=True)
    label = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    category = Column(String, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(UTCDateTime, default=utcnow)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)
    created_by = Column(String, nullable=False)

    folder = relationship("FileFolder", foreign_keys=[folder_id])
    versions = relationship(
        "FileVersion",
        back_populates="file_resource",
        cascade=_REL_ALL_DELETE_ORPHAN,
        foreign_keys="FileVersion.file_id",
    )
    channel_assignments = relationship(
        "FileChannelAssignment",
        back_populates="file_resource",
        cascade=_REL_ALL_DELETE_ORPHAN,
        foreign_keys="FileChannelAssignment.file_id",
    )

    __table_args__ = (
        UniqueConstraint("folder_id", "label", name="uq_file_label_per_folder"),
    )


class FileVersion(Base):
    """One uploaded binary for a FileResource, tagged beta or stable."""

    __tablename__ = "file_versions"

    id = Column(Integer, primary_key=True)
    file_id = Column(
        Integer,
        ForeignKey(_FK_FILE_RESOURCES_ID, ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    channel = Column(String, nullable=False)  # beta | stable
    version_label = Column(String, nullable=False)
    status = Column(String, nullable=False, default="active")  # active | archived
    original_filename = Column(String, nullable=False)
    content_type = Column(String, nullable=True)
    size_bytes = Column(Integer, nullable=False, default=0)
    checksum_sha256 = Column(String, nullable=False)
    storage_path = Column(String, nullable=False, unique=True)
    encrypted = Column(Boolean, nullable=False, default=True)
    uploaded_at = Column(UTCDateTime, default=utcnow, nullable=False)
    uploaded_by = Column(String, nullable=False)
    changelog = Column(Text, nullable=True)

    file_resource = relationship(
        "FileResource",
        back_populates="versions",
        foreign_keys=[file_id],
    )

    __table_args__ = (
        UniqueConstraint("file_id", "version_label", name="uq_file_version_label"),
        CheckConstraint(
            "channel IN ('beta', 'stable')",
            name="ck_file_version_channel",
        ),
    )


class FileChannelAssignment(Base):
    """Beta channel opt-in on a file or folder (inheritance up the tree). Absence → stable."""

    __tablename__ = "file_channel_assignments"

    id = Column(Integer, primary_key=True)
    file_id = Column(
        Integer,
        ForeignKey(_FK_FILE_RESOURCES_ID, ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    folder_id = Column(
        Integer,
        ForeignKey(_FK_FILE_FOLDERS_ID, ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    subject_type = Column(String, nullable=False)  # group | user
    rbac_group_id = Column(
        Integer, ForeignKey(_FK_RBAC_GROUPS_ID, ondelete="CASCADE"), nullable=True
    )
    keycloak_user_id = Column(String, nullable=True, index=True)
    user_display_cache = Column(String, nullable=True)
    channel = Column(String, nullable=False, default="beta")
    assigned_at = Column(UTCDateTime, default=utcnow)
    assigned_by = Column(String, nullable=False)

    file_resource = relationship(
        "FileResource",
        back_populates="channel_assignments",
        foreign_keys=[file_id],
    )
    folder = relationship("FileFolder", foreign_keys=[folder_id])
    rbac_group = relationship("RBACGroup", foreign_keys=[rbac_group_id])

    __table_args__ = (
        CheckConstraint(
            "(file_id IS NOT NULL AND folder_id IS NULL) OR "
            "(file_id IS NULL AND folder_id IS NOT NULL)",
            name="ck_file_channel_target_exclusive",
        ),
        CheckConstraint(
            "channel = 'beta'",
            name="ck_file_channel_assignment_beta_only",
        ),
        subject_exclusive_check("ck_file_channel_assignment_subject_exclusive"),
    )


class AppCredential(VaultCredentialMixin, Base):
    """Encrypted robotic service-account credential (Fernet) — portal vault."""

    __tablename__ = "app_credentials"

    id = Column(Integer, primary_key=True)
    app_slug = Column(
        String,
        ForeignKey(_FK_APPS_SLUG),
        nullable=False,
        unique=True,
        index=True,
    )
    created_at = Column(UTCDateTime, default=utcnow)

    app = relationship("App", back_populates="credentials", foreign_keys=[app_slug])


class UserAppCredential(VaultCredentialMixin, Base):
    """Per-user vault override for an application (Fernet) — optional."""

    __tablename__ = "user_app_credentials"

    id = Column(Integer, primary_key=True)
    app_slug = Column(
        String,
        ForeignKey(_FK_APPS_SLUG),
        nullable=False,
        index=True,
    )
    keycloak_user_id = Column(String, nullable=False, index=True)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "app_slug",
            "keycloak_user_id",
            name="uq_user_app_credential",
        ),
    )

    app = relationship("App", foreign_keys=[app_slug])


class UserAppFavorite(Base):
    """Per-user pinned apps for the portal « Accès rapides » section."""

    __tablename__ = "user_app_favorites"

    id = Column(Integer, primary_key=True)
    keycloak_user_id = Column(String, nullable=False, index=True)
    application_id = Column(
        Integer,
        ForeignKey(_FK_APPS_ID, ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "keycloak_user_id",
            "application_id",
            name="uq_user_app_favorite",
        ),
    )

    app = relationship("App", foreign_keys=[application_id])


class UserPublicAppLink(Base):
    """Per-user personal links to managed-domain public_proxy apps.

    These apps stay out of the RBAC catalogue (/apps) but can be pinned on
    Mon profil → Mes liens (e.g. monitoring exposed as public proxy).
    """

    __tablename__ = "user_public_app_links"

    id = Column(Integer, primary_key=True)
    keycloak_user_id = Column(String, nullable=False, index=True)
    application_id = Column(
        Integer,
        ForeignKey(_FK_APPS_ID, ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)
    # Optional sub-path shortcut on the app's public FQDN (e.g. "/admin/" for a
    # showcase site's back-office). Root pins store "" rather than NULL: NULLs
    # never collide in a unique index, so NULL would allow duplicate root pins.
    path = Column(Text, nullable=True, default="")
    # Optional per-shortcut thumbnail (filename under uploads/user-link-logos/);
    # falls back to the app's catalogue logo when unset.
    logo_path = Column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "keycloak_user_id",
            "application_id",
            "path",
            name="uq_user_public_app_link",
        ),
    )

    app = relationship("App", foreign_keys=[application_id])


class GroupAppCredential(VaultCredentialMixin, Base):
    """Vault credential shared by all members of an RBAC group for one app.

    Priority is explicit: when a user belongs to several groups with a credential
    for the same app, the highest ``priority`` wins (then lowest id).
    """

    __tablename__ = "group_app_credentials"

    id = Column(Integer, primary_key=True)
    rbac_group_id = Column(
        Integer,
        ForeignKey(_FK_RBAC_GROUPS_ID, ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    app_slug = Column(
        String,
        ForeignKey(_FK_APPS_SLUG),
        nullable=False,
        index=True,
    )
    priority = Column(Integer, nullable=False, default=100)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "rbac_group_id",
            "app_slug",
            name="uq_group_app_credential",
        ),
    )

    rbac_group = relationship("RBACGroup", foreign_keys=[rbac_group_id])
    app = relationship("App", foreign_keys=[app_slug])
    exclusions = relationship(
        "GroupAppCredentialExclusion",
        back_populates="group_credential",
        cascade=_REL_ALL_DELETE_ORPHAN,
        foreign_keys="GroupAppCredentialExclusion.group_app_credential_id",
    )


class GroupAppCredentialExclusion(Base):
    """User excluded from a group shared credential — must use individual override."""

    __tablename__ = "group_app_credential_exclusions"

    id = Column(Integer, primary_key=True)
    group_app_credential_id = Column(
        Integer,
        ForeignKey("group_app_credentials.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    keycloak_user_id = Column(String, nullable=False, index=True)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "group_app_credential_id",
            "keycloak_user_id",
            name="uq_group_app_credential_exclusion",
        ),
    )

    group_credential = relationship(
        "GroupAppCredential",
        back_populates="exclusions",
        foreign_keys=[group_app_credential_id],
    )


class RealmConfig(Base):
    """OIDC realm configuration for multi-realm oauth2-proxy."""

    __tablename__ = "realm_configs"

    id = Column(Integer, primary_key=True)
    slug = Column(String, unique=True, nullable=False, index=True)
    name = Column(String, nullable=False)
    issuer_url = Column(String, nullable=False)
    client_id = Column(String, nullable=False)
    client_secret_encrypted = Column(String, nullable=False)
    redirect_uri = Column(String, nullable=False)
    scopes = Column(String, nullable=False, default="openid profile email")
    oauth2_proxy_port = Column(Integer, unique=True, nullable=False)
    oauth2_cookie_secret_encrypted = Column(String, nullable=True)
    is_default = Column(Boolean, default=False, nullable=False)
    enabled = Column(Boolean, default=False, nullable=False)
    # Pilot rollout: accept/issue bastion_session for this realm (Admin toggle).
    oidc_native_session_enabled = Column(Boolean, nullable=False, default=False)
    # Bastion-side MFA for native OIDC: enrollment UI + admin « Configurer OTP ».
    # When false, CONFIGURE_TOTP is refused; login OTP challenge still honored if IdP asks.
    oidc_mfa_enabled = Column(Boolean, nullable=False, default=True)
    # Passwordless sign-in with a bastion-held passkey (requires native session too).
    passkey_login_enabled = Column(Boolean, nullable=False, default=False)
    # Public login chooser: show this realm among Interne / Clients / … options.
    show_on_login = Column(Boolean, nullable=False, default=True)
    # Optional short label for the login audience tabs (overrides heuristic).
    login_label = Column(String, nullable=True)
    # Native OIDC BFF client (per-realm) — secrets Fernet, never returned in clear by API/UI.
    oidc_keycloak_base_url = Column(String, nullable=True)
    oidc_bff_client_id = Column(String, nullable=True)
    oidc_bff_client_secret_encrypted = Column(Text, nullable=True)
    oidc_bff_redirect_uri = Column(String, nullable=True)
    last_test_status = Column(String, nullable=True)
    last_test_detail = Column(Text, nullable=True)
    last_tested_at = Column(UTCDateTime, nullable=True)
    created_at = Column(UTCDateTime, default=utcnow)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)

    # Keycloak Admin API service account (per realm) for RBAC groups sync.
    keycloak_admin_client_id = Column(String, nullable=True)
    keycloak_admin_client_secret_encrypted = Column(String, nullable=True)
    groups_sync_enabled = Column(Boolean, default=False, nullable=False)
    # Optional allowlist: one group name or path per line. Empty = sync all groups.
    groups_sync_include = Column(Text, nullable=True)
    last_groups_sync_at = Column(UTCDateTime, nullable=True)
    last_groups_sync_status = Column(String, nullable=True)  # "ok" | "error"
    last_groups_sync_error = Column(String, nullable=True)

    # Keycloak Admin API service account (per realm) for user provisioning (WRITE:
    # manage-users). Distinct from the read-oriented sync account above.
    # provisioning_enabled is an EXPLICIT opt-in (never auto-derived from the
    # credentials being present, unlike groups_sync_enabled — write access to
    # Keycloak deserves a conscious checkbox).
    keycloak_provision_client_id = Column(String, nullable=True)
    keycloak_provision_client_secret_encrypted = Column(String, nullable=True)
    provisioning_enabled = Column(Boolean, default=False, nullable=False)

    # Public « Demander un accès » form on the login page → AccessRequest queue.
    access_request_enabled = Column(Boolean, default=False, nullable=False)
    # Auto-email the temporary Keycloak password after create / reset (needs global SMTP).
    send_credentials_email = Column(Boolean, default=False, nullable=False)

    @property
    def oauth2_proxy_url(self) -> str:
        # Loopback to local oauth2-proxy process (not browser-facing).
        return f"http://127.0.0.1:{self.oauth2_proxy_port}"  # NOSONAR python:S5332


# BastionAccount lifecycle statuses (String column + Python constants, no SQL Enum —
# same convention as credential_mode / access_mode).
BASTION_ACCOUNT_STATUSES: tuple[str, ...] = (
    "pending",  # internal row created, Keycloak user not created yet (or failed)
    "keycloak_created",  # Keycloak user exists, no app provisioning attempted/pending
    "provisioned",  # all attempted app provisionings succeeded (or not_applicable)
    "partial_failure",  # at least one app provisioning failed — never masked
)

# How the account entered bastion tracking.
# - bastion: created via Admin « Nouvel utilisateur » (local form → Keycloak push)
# - keycloak: reserved if we later link an existing IdP user into BastionAccount
BASTION_ACCOUNT_ORIGINS: tuple[str, ...] = ("bastion", "keycloak")
BASTION_ACCOUNT_ORIGIN_BASTION = "bastion"
BASTION_ACCOUNT_ORIGIN_KEYCLOAK = "keycloak"

PROVISIONING_STATUSES: tuple[str, ...] = (
    "pending",
    "success",
    "failed",
    "not_applicable",
)


class BastionAccount(Base):
    """User account created from bastion-app, pushed to a Keycloak realm.

    Each pipeline step (Keycloak creation, group assignment, per-app provisioning)
    has its own visible status — never an optimistic aggregate (spec §1).
    """

    __tablename__ = "bastion_accounts"

    id = Column(Integer, primary_key=True)

    realm_id = Column(Integer, ForeignKey(_FK_REALM_CONFIGS_ID), nullable=False, index=True)
    username = Column(String, nullable=False)
    email = Column(String, nullable=False)
    first_name = Column(String, nullable=True)
    last_name = Column(String, nullable=True)
    # Société / organisation — drives auto company RBAC+Keycloak group
    organization = Column(String, nullable=True)

    # Filled only after successful Keycloak creation (no phantom accounts).
    keycloak_user_id = Column(String, nullable=True, index=True)
    status = Column(String, default="pending", nullable=False)
    # bastion = form local ; keycloak = linked IdP user (see BASTION_ACCOUNT_ORIGINS)
    origin = Column(String, default=BASTION_ACCOUNT_ORIGIN_BASTION, nullable=False)
    # Targets chosen on create — kept so « Relancer Keycloak » can finish the pipeline.
    pending_group_ids = Column(JSON, nullable=True)
    pending_application_ids = Column(JSON, nullable=True)

    created_by = Column(String, nullable=False)  # bastion admin (email)
    created_at = Column(UTCDateTime, default=utcnow)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)
    last_error = Column(String, nullable=True)  # last blocking error message
    # Lifecycle (Admin → Configuration → Comptes) — inactivity / password age.
    last_login_at = Column(UTCDateTime, nullable=True)
    password_changed_at = Column(UTCDateTime, nullable=True)
    disabled_at = Column(UTCDateTime, nullable=True)
    disabled_reason = Column(String, nullable=True)
    last_inactivity_warn_at = Column(UTCDateTime, nullable=True)
    last_inactivity_warn_stage = Column(Integer, nullable=True)
    last_password_warn_at = Column(UTCDateTime, nullable=True)

    realm = relationship("RealmConfig", foreign_keys=[realm_id])
    provisionings = relationship(
        "BastionAccountProvisioning",
        back_populates="account",
        cascade=_REL_ALL_DELETE_ORPHAN,
        foreign_keys="BastionAccountProvisioning.bastion_account_id",
    )

    __table_args__ = (
        UniqueConstraint("realm_id", "username", name="uq_bastion_account_realm_username"),
    )


class BastionAccountProvisioning(Base):
    """One row per (account, application) provisioning attempt — partial by nature."""

    __tablename__ = "bastion_account_provisioning"

    id = Column(Integer, primary_key=True)

    bastion_account_id = Column(
        Integer, ForeignKey("bastion_accounts.id"), nullable=False, index=True
    )
    application_id = Column(Integer, ForeignKey(_FK_APPS_ID), nullable=False, index=True)

    driver_name = Column(String, nullable=False)  # "crushftp" | "generic" | "none"
    status = Column(String, default="pending", nullable=False)
    # Driver message (success or precise error) — NEVER a plaintext secret.
    detail = Column(String, nullable=True)
    attempted_at = Column(UTCDateTime, default=utcnow)

    account = relationship(
        "BastionAccount", back_populates="provisionings", foreign_keys=[bastion_account_id]
    )
    application = relationship("App", foreign_keys=[application_id])

    __table_args__ = (
        UniqueConstraint(
            "bastion_account_id",
            "application_id",
            name="uq_bastion_account_provisioning_app",
        ),
    )


class BreakGlassAccount(Base):
    """Break-glass account — portal access outside Keycloak."""

    __tablename__ = "breakglass_accounts"

    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    hashed_password = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    last_used_at = Column(UTCDateTime, nullable=True)
    created_at = Column(UTCDateTime, default=utcnow)


class BreakGlassSession(RevocationMixin, IdentityBindingMixin, Base):
    """Break-glass JWT session registry (jti denylist for targeted revocation).

    The JWT remains the source of truth for identity/expiry. This table stores
    issued sessions so an admin can revoke one ``jti`` without rotating the
    shared HS256 secret. Rows past ``expires_at`` may be purged after a short
    retention window (see ``purge_expired_breakglass_sessions``).

    Identity-binding columns (IP subnet + fingerprint) detect session hijacking
    after theft of a still-valid cookie (see ``app.security.session_binding_service``).
    """

    __tablename__ = "breakglass_sessions"

    id = Column(Integer, primary_key=True)
    jti = Column(String, unique=True, nullable=False, index=True)
    username = Column(String, nullable=False, index=True)
    issued_at = Column(UTCDateTime, nullable=False, default=utcnow)
    expires_at = Column(UTCDateTime, nullable=False)
    # Identity-binding columns are nullable for rows created before that deploy.
    mismatch_count = Column(Integer, nullable=True, default=0)
    # Rotation chain (anti-replay): same chain_id across jti rotations from one login.
    chain_id = Column(String, nullable=True, index=True)
    superseded_by = Column(String, nullable=True, index=True)
    superseded_at = Column(UTCDateTime, nullable=True)
    chain_revoked = Column(Boolean, nullable=False, default=False)


class SsoSessionAnchor(IdentityBindingMixin, Base):
    """SSO (oauth2-proxy) identity binding keyed by cookie hash (never plaintext)."""

    __tablename__ = "sso_session_anchors"

    id = Column(Integer, primary_key=True)
    cookie_hash = Column(String, unique=True, nullable=False, index=True)
    username = Column(String, nullable=True, index=True)
    mismatch_count = Column(Integer, nullable=False, default=0)
    first_seen = Column(UTCDateTime, nullable=False, default=utcnow)
    last_seen = Column(UTCDateTime, nullable=False, default=utcnow)


class OidcSession(RevocationMixin, Base):
    """Native bastion OIDC session registry (distinct from oauth2-proxy cookies).

    Mirrors ``BreakGlassSession``: JWT ``jti`` is the revocation key; identity-binding
    columns detect cookie theft (same shape as ``SsoSessionAnchor`` / break-glass).
    """

    __tablename__ = "oidc_sessions"

    id = Column(Integer, primary_key=True)
    jti = Column(String, unique=True, nullable=False, index=True)
    sub = Column(String, nullable=False, index=True)
    username = Column(String, nullable=True)
    realm = Column(String, nullable=False)
    issued_at = Column(UTCDateTime, nullable=False, default=utcnow)
    expires_at = Column(UTCDateTime, nullable=False)
    # Identity binding (nullable until first successful bind).
    ip_subnet = Column(String, nullable=True)
    fingerprint_hash = Column(String, nullable=True)


class OidcLoginAttempt(Base):
    """Short-lived server-side state between password and OTP headless steps.

    Cookie jar + OTP form fields are Fernet-encrypted. Never expose to the browser.
    """

    __tablename__ = "oidc_login_attempts"

    attempt_id = Column(String, primary_key=True)
    realm = Column(String, nullable=False, index=True)
    username = Column(String, nullable=False)
    keycloak_cookies_encrypted = Column(Text, nullable=False)
    otp_form_encrypted = Column(Text, nullable=False)
    code_verifier = Column(String, nullable=False)
    state = Column(String, nullable=False)
    keycloak_base_url = Column(String, nullable=False)
    keycloak_realm = Column(String, nullable=False)
    client_id = Column(String, nullable=False)
    redirect_uri = Column(String, nullable=False)
    otp_failures = Column(Integer, nullable=False, default=0)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    expires_at = Column(UTCDateTime, nullable=False, index=True)


class AuditLog(Base):
    """Admin action audit journal."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True)
    actor = Column(String, nullable=False)
    action = Column(String, nullable=False, index=True)
    target = Column(String, nullable=True)
    details = Column(JSON, nullable=True)
    ip_address = Column(String, nullable=True)
    # Catalogue-derived fields (nullable for historical rows pre-event-codes).
    event_code = Column(String, nullable=True, index=True)
    severity = Column(String, nullable=True, index=True)
    created_at = Column(UTCDateTime, default=utcnow, index=True)


class SavedLogView(Base):
    """Per-user saved filter/column combination for /admin/logs Audit tab."""

    __tablename__ = "saved_log_views"
    __table_args__ = (
        UniqueConstraint("user_email", "name", name="uq_saved_log_view_user_name"),
    )

    id = Column(Integer, primary_key=True)
    user_email = Column(String, nullable=False, index=True)
    name = Column(String, nullable=False)
    filters_json = Column(JSON, nullable=False, default=dict)
    columns_json = Column(JSON, nullable=False, default=list)
    is_system = Column(Boolean, nullable=False, default=False, server_default="0")
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)


class AdminLogsUserPrefs(Base):
    """Per-user column preferences for /admin/logs (not a named view)."""

    __tablename__ = "admin_logs_user_prefs"

    user_email = Column(String, primary_key=True)
    columns_json = Column(JSON, nullable=False, default=list)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)


class ActiveSession(Base):
    """Live portal / application session registry for the Sessions UI."""

    __tablename__ = "active_sessions"

    id = Column(String, primary_key=True)
    kind = Column(String, nullable=False, index=True)  # user | app
    user_email = Column(String, nullable=False, index=True)
    username = Column(String, nullable=False)
    realm = Column(String, nullable=False)
    protocol = Column(String, nullable=False)
    target = Column(String, nullable=False)
    source_ip = Column(String, nullable=True)
    status = Column(String, nullable=False, default="active")
    started_at = Column(UTCDateTime, default=utcnow, nullable=False)
    last_seen_at = Column(UTCDateTime, default=utcnow, nullable=False)
    details = Column(JSON, nullable=True)  # cookie diagnostics, credential source, …
    last_verified_at = Column(UTCDateTime, nullable=True)
    last_verified_status = Column(String, nullable=True)  # active | invalid | unknown


class PortalSettings(Base):
    """Singleton global portal settings (id=1)."""

    __tablename__ = "portal_settings"

    id = Column(Integer, primary_key=True, default=1)
    subdomain_sso_enabled = Column(Boolean, nullable=False, default=False)
    # Recommended Fernet key rotation cadence (days). Admin-editable; never auto-rotates.
    vault_key_rotation_days = Column(Integer, nullable=False, default=180)
    # Optional UI/Ansible-generated break-glass JWT HMAC (Fernet) when env unset.
    breakglass_jwt_secret_encrypted = Column(Text, nullable=True)
    # Previous UI secret kept for validation during rotation (never logged in clear).
    breakglass_jwt_secret_previous_encrypted = Column(Text, nullable=True)
    # Global native OIDC session JWT HMAC (Fernet) — one portal-wide signing key.
    oidc_session_jwt_secret_encrypted = Column(Text, nullable=True)
    # Session-cookie hop HMAC (Fernet) — DB source of truth; env only for pytest override.
    session_hop_secret_encrypted = Column(Text, nullable=True)
    # Portal signing secret (CSRF / flash / MFA cookie base) — distinct from the
    # nginx internal token (S7). Env PORTAL_SIGNING_SECRET overrides.
    portal_signing_secret_encrypted = Column(Text, nullable=True)
    # Optional Postgres hot store (sessions / audit / rate) — config stays on SQLite.
    hot_store_enabled = Column(Boolean, nullable=False, default=False)
    hot_store_host = Column(String, nullable=True)
    hot_store_port = Column(Integer, nullable=True)
    hot_store_database = Column(String, nullable=True)
    hot_store_user = Column(String, nullable=True)
    hot_store_password_encrypted = Column(Text, nullable=True)
    hot_store_sslmode = Column(String, nullable=True)  # prefer | require | disable
    hot_store_last_migrate_at = Column(UTCDateTime, nullable=True)
    hot_store_last_migrate_summary = Column(Text, nullable=True)
    # Guided wizard state (schema lock + test/migrate skip).
    hot_store_schema_prepared_at = Column(UTCDateTime, nullable=True)
    hot_store_schema_prepared_by = Column(String, nullable=True)
    hot_store_last_test_at = Column(UTCDateTime, nullable=True)
    hot_store_last_test_ok = Column(Boolean, nullable=True)
    hot_store_last_test_ms = Column(Float, nullable=True)
    hot_store_last_test_error = Column(Text, nullable=True)
    hot_store_migrate_skipped_at = Column(UTCDateTime, nullable=True)
    hot_store_migrate_skipped_by = Column(String, nullable=True)

    # Global outbound SMTP (Admin → Général → Configuration). Used for
    # credential emails and access-request notifications — not per-realm.
    smtp_enabled = Column(Boolean, nullable=False, default=False)
    smtp_host = Column(String, nullable=True)
    smtp_port = Column(Integer, nullable=True)
    smtp_use_tls = Column(Boolean, nullable=False, default=True)
    smtp_username = Column(String, nullable=True)
    smtp_password_encrypted = Column(Text, nullable=True)
    smtp_from_email = Column(String, nullable=True)
    smtp_from_name = Column(String, nullable=True)

    # Daily ops recap email (domains / pending accounts / alerts) — uses SMTP above.
    daily_recap_enabled = Column(Boolean, nullable=False, default=False)
    daily_recap_email = Column(String, nullable=True)
    daily_recap_hour = Column(Integer, nullable=False, default=7)  # 0–23, Europe/Paris
    daily_recap_last_sent_at = Column(UTCDateTime, nullable=True)

    # BastionAccount lifecycle (inactivity disable + password renewal mails).
    account_lifecycle_enabled = Column(Boolean, nullable=False, default=False)
    account_inactivity_days = Column(Integer, nullable=False, default=180)
    # Comma-separated days-before-disable for warning emails (e.g. "30,14,7").
    account_inactivity_warn_days = Column(String, nullable=False, default="30,14,7")
    account_password_max_age_days = Column(Integer, nullable=False, default=90)
    account_password_warn_days = Column(Integer, nullable=False, default=14)
    account_lifecycle_last_run_at = Column(UTCDateTime, nullable=True)

    # Gradual auto-renewal of application vault passwords (CrushFTP, etc.) via API.
    # Disabled by default — worker no-ops until explicitly enabled in Admin → Configuration.
    app_credential_renewal_enabled = Column(Boolean, nullable=False, default=False)
    app_credential_max_age_days = Column(Integer, nullable=False, default=90)
    app_credential_batch_size = Column(Integer, nullable=False, default=5)
    app_credential_renewal_interval_minutes = Column(Integer, nullable=False, default=60)
    app_credential_renewal_last_run_at = Column(UTCDateTime, nullable=True)

    # Optional LLM assistant (Ollama, local or remote). Admin toggle, off by
    # default; env LLM_ENABLED=false is a hard kill switch. Nothing in the portal
    # depends on it.
    llm_enabled = Column(Boolean, nullable=False, default=False)
    llm_base_url = Column(String, nullable=True)  # https://ollama.example:11434 (env OLLAMA_URL fallback)
    llm_api_token_encrypted = Column(Text, nullable=True)  # Bearer token (reverse proxy), Fernet
    llm_tls_verify = Column(Boolean, nullable=False, default=True)  # off = self-signed accepted
    llm_model = Column(String, nullable=True)  # chosen among llm_models_json
    llm_models_json = Column(JSON, nullable=True)  # models seen at the last successful test
    llm_last_probe_at = Column(UTCDateTime, nullable=True)
    llm_last_probe_ok = Column(Boolean, nullable=True)
    llm_last_probe_error = Column(Text, nullable=True)
    # Server facts seen at the last test (/api/ps: loaded models and their context).
    llm_server_info = Column(JSON, nullable=True)
    # Admin overrides of env LLM_TIMEOUT_S / LLM_NUM_CTX (0 = use the server's context).
    llm_timeout_s = Column(Integer, nullable=True)
    llm_num_ctx = Column(Integer, nullable=True)
    # Automatic WAF threat analysis (leader job) and its event cursor.
    llm_waf_auto_enabled = Column(Boolean, nullable=False, default=True)
    llm_waf_last_event_at = Column(UTCDateTime, nullable=True)
    # End-user companion (access / security / company contact only). Off by default,
    # needs llm_enabled too; logged-in users only.
    llm_companion_enabled = Column(Boolean, nullable=False, default=False)
    # Autonomous response (alert / revoke the requester's other sessions / temporary IP ban)
    # to dangerous situations spotted by the companion and verified WAF threats. Fixed
    # thresholds decide, never the model alone. Off by default; needs llm_enabled.
    llm_auto_response_enabled = Column(Boolean, nullable=False, default=False)

    # Site identity (Admin setup wizard) — preferred over .env when set.
    portal_domain = Column(String, nullable=True)
    default_realm_slug = Column(String, nullable=True)
    setup_wizard_completed_at = Column(UTCDateTime, nullable=True)
    # Extra apex / parent domains for unknown-Host discovery (newline or CSV).
    # Always combined with the portal parent (portal.example.com → example.com).
    managed_domain_suffixes = Column(Text, nullable=True)

    # MTA-STS policy publication (Admin → Configuration) — nginx edge serves
    # https://mta-sts.<mail_domain>/.well-known/mta-sts.txt (RFC 8461).
    mta_sts_enabled = Column(Boolean, nullable=False, default=False)
    mta_sts_mail_domain = Column(String, nullable=True)
    mta_sts_mode = Column(String, nullable=False, default="testing")  # testing|enforce|none
    mta_sts_mx_hosts = Column(Text, nullable=True)  # newline-separated MX patterns
    mta_sts_max_age = Column(Integer, nullable=False, default=604800)
    mta_sts_published_at = Column(UTCDateTime, nullable=True)
    # When false, public Internet discovery uses mta_sts_public_mail_domain (split DNS).
    mta_sts_same_public_domain = Column(Boolean, nullable=False, default=True)
    mta_sts_public_mail_domain = Column(String, nullable=True)
    # Newline/comma-separated public recursive DNS IPs used by Admin → Vérifier.
    mta_sts_public_dns_resolvers = Column(Text, nullable=True)

    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)


class BrandingSettings(Base):
    """Singleton public-portal branding (id=1) — anonymized login surface."""

    __tablename__ = "branding_settings"

    id = Column(Integer, primary_key=True, default=1)

    company_name = Column(String, nullable=False, default="Portail sécurisé")
    logo_path = Column(String, nullable=True)
    favicon_path = Column(String, nullable=True)
    page_title = Column(String, nullable=False, default="Connexion")

    accent_color = Column(String, nullable=False, default="#3d5bdb")
    # Company palette: primary (= accent_color), secondary (gradients/dim), highlight (hover/focus).
    secondary_color = Column(String, nullable=False, default="#2a3fa8")
    highlight_color = Column(String, nullable=False, default="#7b93ff")
    default_theme = Column(String, nullable=False, default="dark")  # dark | light
    welcome_text = Column(Text, nullable=True)

    footer_text = Column(Text, nullable=True)
    support_contact = Column(String, nullable=True)
    # False = hide product name on public pages (default for internet-facing installs).
    show_product_branding = Column(Boolean, nullable=False, default=False)

    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)


class SecurityPolicy(Base):
    """Singleton anti-abuse policy (id=1): enable flag + break-glass IP lists."""

    __tablename__ = "security_policy"

    id = Column(Integer, primary_key=True, default=1)
    enabled = Column(Boolean, nullable=False, default=True)
    # Empty allow list = keep default RFC1918 LAN gate. Deny always wins.
    breakglass_allow_cidrs = Column(Text, nullable=False, default="")
    breakglass_deny_cidrs = Column(Text, nullable=False, default="")
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)


class SecurityBanRule(Base):
    """Configurable anti-abuse rule (hammering, failed login, decoy usernames, …)."""

    __tablename__ = "security_ban_rules"
    __table_args__ = (UniqueConstraint("rule_type", name="uq_security_ban_rule_type"),)

    id = Column(Integer, primary_key=True)
    # hammering | hammering_login | failed_login | successful_login |
    # hack_username | concurrent_connections
    rule_type = Column(String, nullable=False, index=True)
    enabled = Column(Boolean, nullable=False, default=True)
    threshold = Column(Integer, nullable=False, default=0)
    window_seconds = Column(Integer, nullable=False, default=0)
    # Ban duration in minutes when ban_permanent is False. Ignored if permanent.
    ban_minutes = Column(Integer, nullable=False, default=60)
    # Explicit permanent ban (never inferred from ban_minutes=0 alone).
    ban_permanent = Column(Boolean, nullable=False, default=False)
    # Extra JSON (e.g. {"usernames": ["admin","root"]} for hack_username).
    config_json = Column(JSON, nullable=True)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)


class SecurityBan(Base):
    """Active or historical ban targeting an IP or username."""

    __tablename__ = "security_bans"

    id = Column(Integer, primary_key=True)
    # ip | username
    target_type = Column(String, nullable=False, index=True)
    target = Column(String, nullable=False, index=True)
    reason = Column(String, nullable=False, default="")
    # hammering | failed_login | hack_username | manual | concurrent_connections
    rule_type = Column(String, nullable=True)
    banned_at = Column(UTCDateTime, nullable=False, default=utcnow)
    # null + permanent=True → permanent; null + permanent=False should not occur
    expires_at = Column(UTCDateTime, nullable=True)
    permanent = Column(Boolean, nullable=False, default=False)
    lifted_at = Column(UTCDateTime, nullable=True)
    lifted_by = Column(String, nullable=True)
    created_by = Column(String, nullable=True)


class WafProfile(Base):
    """Profil ModSecurity/CRS (Admin → WAF).

    N'écrase pas les fichiers statiques (engine-*.conf / crs-setup.conf /
    waf-basic.conf). Les exports n'écrivent que des overlays générés.
    """

    __tablename__ = "waf_profiles"

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False, unique=True)
    # off | detection_only | on
    mode = Column(String, nullable=False, default="on")
    # Inbound anomaly threshold; clamped to [3, 10] on export (default 5).
    anomaly_threshold = Column(Integer, nullable=False, default=5)
    # OWASP CRS paranoia (blocking + detection); clamped to [1, 4] on export (default 1).
    paranoia_level = Column(Integer, nullable=False, default=1)
    # Promote SecurityBan(ip) into nginx deny only if permanent OR
    # historical ban count for that IP >= this value (default 3).
    ip_deny_min_occurrences = Column(Integer, nullable=False, default=3)
    # Portal limit_req zones — rates as requests/second (nginx export).
    # auth → portal_login, api → portal_api, nav → portal_standard.
    portal_login_rate = Column(Integer, nullable=False, default=2)
    portal_login_burst = Column(Integer, nullable=False, default=5)
    portal_api_rate = Column(Integer, nullable=False, default=50)
    portal_api_burst = Column(Integer, nullable=False, default=20)
    portal_standard_rate = Column(Integer, nullable=False, default=20)
    portal_standard_burst = Column(Integer, nullable=False, default=10)
    # Dashboard Sentinel: ip-api.com geolocation (toggle from Admin WAF).
    ip_geoloc_enabled = Column(Boolean, nullable=False, default=True)
    # Pre-CRS virtual patch pack (docker/nginx/modsecurity/bastion-virtual-patches.conf).
    # Legacy boolean kept in sync with mode (!= off) for older readers.
    patch_php2shell_enabled = Column(Boolean, nullable=False, default=True)
    # off | detection | on — see waf_virtual_patches.VALID_PACK_MODES.
    patch_php2shell_mode = Column(String, nullable=False, default="on")
    # Extended packs (catalog Phase F) — default off until admin arms detection.
    patch_wordpress_cms_mode = Column(String, nullable=False, default="off")
    patch_api_json_strict_mode = Column(String, nullable=False, default="off")
    patch_rce_extended_mode = Column(String, nullable=False, default="off")
    is_active = Column(Boolean, nullable=False, default=False, index=True)
    created_by = Column(String, nullable=True)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)


class WafExclusion(Base):
    """Targeted CRS exclusion (rule id + optional URI/host/variable). Soft-disable via active=False."""

    __tablename__ = "waf_exclusions"

    id = Column(Integer, primary_key=True)
    uri_pattern = Column(String, nullable=True)
    host = Column(String, nullable=True)
    crs_rule_id = Column(Integer, nullable=True)
    # rule | args | args_names | cookies | headers
    scope_kind = Column(String, nullable=False, default="rule")
    # Parameter / cookie / header name when scope_kind != rule
    target_name = Column(String, nullable=True)
    # exact | prefix | regex — how uri_pattern is matched
    uri_match = Column(String, nullable=False, default="exact")
    reason = Column(String, nullable=False)
    active = Column(Boolean, nullable=False, default=True, index=True)
    created_by = Column(String, nullable=True)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)


class SecurityAllowlistEntry(Base):
    """IP or username that must never be banned."""

    __tablename__ = "security_allowlist"
    __table_args__ = (
        UniqueConstraint("entry_type", "value", name="uq_security_allowlist_type_value"),
    )

    id = Column(Integer, primary_key=True)
    # ip | username
    entry_type = Column(String, nullable=False, index=True)
    value = Column(String, nullable=False)
    comment = Column(String, nullable=True)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    created_by = Column(String, nullable=True)


class SecurityRateEvent(Base):
    """Sliding-window rate events shared across workers (SQLite / SQLCipher)."""

    __tablename__ = "security_rate_events"
    # Same name as migration 044 so create_all (tests, Postgres hot store) and
    # Alembic produce the index the sliding-window queries rely on.
    __table_args__ = (
        Index("ix_security_rate_events_kind_key_at", "kind", "key", "occurred_at"),
    )

    id = Column(Integer, primary_key=True)
    # hammer | hammer_login | fail_ip | fail_user | success_ip
    kind = Column(String, nullable=False)
    key = Column(String, nullable=False)
    occurred_at = Column(UTCDateTime, nullable=False, default=utcnow, index=True)


class ContainerLogsSettings(Base):
    """Singleton config for /admin/logs Containers tab (id=1). Never mounts docker.sock."""

    __tablename__ = "container_logs_settings"

    id = Column(Integer, primary_key=True, default=1)
    enabled = Column(Boolean, nullable=False, default=False)
    # HTTP base URL of the read-only docker-socket-proxy (e.g. http://docker-socket-proxy:2375).
    proxy_url = Column(String, nullable=False, default="")
    # JSON list of Compose service / container names allowed in the UI.
    allowed_containers = Column(JSON, nullable=False, default=list)
    tail_lines = Column(Integer, nullable=False, default=200)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)


class SiemForwardingSettings(Base):
    """Singleton SIEM forwarder config (id=1). Disabled by default."""

    __tablename__ = "siem_forwarding_settings"

    id = Column(Integer, primary_key=True, default=1)
    enabled = Column(Boolean, nullable=False, default=False)
    # syslog_tls | webhook_https
    protocol = Column(String, nullable=False, default="webhook_https")
    syslog_host = Column(String, nullable=False, default="")
    syslog_port = Column(Integer, nullable=False, default=6514)
    syslog_tls_verify = Column(Boolean, nullable=False, default=True)
    # Logical relative path under PORTAL_DATA_DIR (never a host-absolute Docker path).
    syslog_ca_relative_path = Column(String, nullable=True)
    syslog_ca_logical_name = Column(String, nullable=True)
    syslog_ca_subject = Column(String, nullable=True)
    syslog_ca_issuer = Column(String, nullable=True)
    syslog_ca_fingerprint_sha256 = Column(String, nullable=True)
    syslog_ca_not_before = Column(UTCDateTime, nullable=True)
    syslog_ca_not_after = Column(UTCDateTime, nullable=True)
    syslog_ca_uploaded_at = Column(UTCDateTime, nullable=True)
    syslog_ca_uploaded_by = Column(String, nullable=True)
    # Fernet ciphertext of the CA PEM — source of truth; file under certs/siem/
    # is rematerialized from this blob when missing after redeploy / volume loss.
    syslog_ca_pem_encrypted = Column(Text, nullable=True)
    webhook_url = Column(String, nullable=False, default="")
    # none | bearer | basic
    webhook_auth_type = Column(String, nullable=False, default="none")
    # Fernet ciphertext — never store plaintext tokens here.
    webhook_auth_secret_encrypted = Column(Text, nullable=True)
    # allowlist | denylist
    filter_mode = Column(String, nullable=False, default="denylist")
    # JSON list of audit action names
    filter_actions = Column(JSON, nullable=False, default=list)
    retry_max_queue_size = Column(Integer, nullable=False, default=5000)
    retry_max_age_minutes = Column(Integer, nullable=False, default=1440)
    last_success_at = Column(UTCDateTime, nullable=True)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)


class SiemOutboxEntry(Base):
    """Persistent SIEM delivery queue (survives process restart)."""

    __tablename__ = "siem_outbox"

    id = Column(Integer, primary_key=True)
    audit_log_id = Column(Integer, nullable=False, index=True)
    action = Column(String, nullable=False, index=True)
    # Snapshot of serialize_audit_row at enqueue time (already masked details).
    payload_json = Column(JSON, nullable=False)
    attempts = Column(Integer, nullable=False, default=0)
    next_attempt_at = Column(UTCDateTime, nullable=False, default=utcnow, index=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow, index=True)


class AcmeSettings(Base):
    """Singleton ACME / Let's Encrypt config for public_proxy (id=1)."""

    __tablename__ = "acme_settings"

    id = Column(Integer, primary_key=True, default=1)
    enabled = Column(Boolean, nullable=False, default=False)
    # dns_cf | … (acme.sh DNS API plugin name)
    dns_api = Column(String, nullable=False, default="dns_cf")
    # letsencrypt | letsencrypt_test
    acme_ca = Column(String, nullable=False, default="letsencrypt")
    # Fernet ciphertext — Cloudflare API token (never plaintext)
    cf_token_encrypted = Column(Text, nullable=True)
    cf_account_id = Column(String, nullable=False, default="")
    cf_zone_id = Column(String, nullable=False, default="")
    # Last admin-triggered or sidecar-reported reconcile
    last_reconcile_at = Column(UTCDateTime, nullable=True)
    last_reconcile_status = Column(String, nullable=True)  # ok | error | pending
    last_reconcile_message = Column(Text, nullable=True)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)


class CertificateDomain(Base):
    """Per-FQDN ACME lifecycle (DNS-01 sidecar or native HTTP-01).

    Private keys and PEMs stay on the shared certs volume — never in this row.
    """

    __tablename__ = "acme_certificate_domains"
    __table_args__ = (
        UniqueConstraint("domain", name="uq_acme_certificate_domains_domain"),
        CheckConstraint(
            "provider_type IN ('dns_cloudflare', 'http_native')",
            name="ck_acme_cert_domain_provider",
        ),
        CheckConstraint(
            "status IN ('pending', 'valid', 'expired', 'failed')",
            name="ck_acme_cert_domain_status",
        ),
    )

    id = Column(Integer, primary_key=True)
    domain = Column(String, nullable=False, index=True)
    # dns_cloudflare → acme.sh sidecar; http_native → app/acme/native_client
    provider_type = Column(String, nullable=False, default="dns_cloudflare")
    status = Column(String, nullable=False, default="pending")
    valid_until = Column(UTCDateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)


class ManagedDomain(Base):
    """Apex DNS domain the bastion publishes apps under (multi-domain).

    ``App.public_fqdn`` stays the source of truth: an app belongs to the
    managed domain whose name is the longest suffix of its FQDN. Rows carry
    the per-domain ACME configuration; every empty / NULL field inherits the
    global ``AcmeSettings`` value (default domain = legacy behaviour).
    """

    __tablename__ = "managed_domains"
    __table_args__ = (
        UniqueConstraint("domain", name="uq_managed_domains_domain"),
        CheckConstraint(
            "challenge IN ('auto', 'dns-01', 'http-01')",
            name="ck_managed_domains_challenge",
        ),
    )

    id = Column(Integer, primary_key=True)
    domain = Column(String, nullable=False, index=True)
    is_default = Column(Boolean, nullable=False, default=False)
    enabled = Column(Boolean, nullable=False, default=True)
    # auto = legacy behaviour (DNS-01 when the CF token is set, else HTTP-01)
    challenge = Column(String, nullable=False, default="auto")
    # Cloudflare zone of this apex for DNS-01 ("" = global AcmeSettings zone)
    cf_zone_id = Column(String, nullable=False, default="")
    # NULL = inherit AcmeSettings.enabled; True/False = per-domain override
    acme_enabled = Column(Boolean, nullable=True)
    # "" = inherit AcmeSettings.acme_ca; else letsencrypt | letsencrypt_test
    acme_ca = Column(String, nullable=False, default="")
    # Cloudflare account of this apex ("" = global, or none with an own token)
    cf_account_id = Column(String, nullable=False, default="")
    # Fernet-encrypted Cloudflare API token (NULL = global AcmeSettings token)
    cf_token_encrypted = Column(Text, nullable=True)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)


class AdminMfaCredential(Base):
    """Admin second-factor credentials (TOTP Phase A; WebAuthn columns for Phase B).

    Secrets stay Fernet-encrypted; never log ``totp_secret`` plaintext.
    Identity key is ``user_email`` (oauth2-proxy / break-glass), not a local user id.
    """

    __tablename__ = "admin_mfa_credential"
    __table_args__ = (
        UniqueConstraint("user_email", name="uq_admin_mfa_credential_user_email"),
    )

    id = Column(Integer, primary_key=True)
    user_email = Column(String, nullable=False, index=True)
    # Factor A — TOTP (Fernet ciphertext)
    totp_secret = Column(Text, nullable=True)
    totp_enabled = Column(Boolean, nullable=False, default=False)
    # Factor B — WebAuthn / Passkeys (nullable until Phase B)
    webauthn_credential_id = Column(String, nullable=True, unique=True)
    webauthn_public_key = Column(Text, nullable=True)
    webauthn_sign_count = Column(Integer, nullable=True, default=0)
    webauthn_transports = Column(JSON, nullable=True)
    webauthn_enabled = Column(Boolean, nullable=False, default=False)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)


class UserWebauthnHandle(Base):
    """Opaque WebAuthn ``user.id`` per Keycloak identity (discoverable login).

    Random bytes, never derived from the e-mail: the authenticator hands it back
    on usernameless sign-in, so it must not be correlatable nor change with the
    e-mail address.
    """

    __tablename__ = "user_webauthn_handles"
    __table_args__ = (
        UniqueConstraint("realm_id", "keycloak_sub", name="uq_user_webauthn_handle_identity"),
    )

    id = Column(Integer, primary_key=True)
    realm_id = Column(Integer, ForeignKey(_FK_REALM_CONFIGS_ID), nullable=False, index=True)
    keycloak_sub = Column(String, nullable=False)
    user_handle = Column(String, nullable=False, unique=True)  # base64url
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)


class UserPasskey(RevocationMixin, Base):
    """End-user passkey (primary, passwordless factor) — public key only.

    Identity is the Keycloak ``sub`` within a realm; ``username`` is a display /
    audit copy. Several passkeys per user (phone, laptop, security key…).
    """

    __tablename__ = "user_passkeys"

    id = Column(Integer, primary_key=True)
    realm_id = Column(Integer, ForeignKey(_FK_REALM_CONFIGS_ID), nullable=False, index=True)
    keycloak_sub = Column(String, nullable=False, index=True)
    username = Column(String, nullable=True)
    credential_id = Column(String, nullable=False, unique=True)  # base64url
    public_key = Column(Text, nullable=False)  # COSE, base64url
    sign_count = Column(Integer, nullable=False, default=0)
    transports = Column(JSON, nullable=True)
    aaguid = Column(String, nullable=True)
    # Multi-device (synced) credential vs bound to one authenticator.
    backup_eligible = Column(Boolean, nullable=False, default=False)
    backup_state = Column(Boolean, nullable=False, default=False)
    name = Column(String, nullable=True)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    last_used_at = Column(UTCDateTime, nullable=True)
    last_used_ip = Column(String, nullable=True)

    realm = relationship("RealmConfig", foreign_keys=[realm_id])

    __table_args__ = (Index("ix_user_passkeys_identity", "realm_id", "keycloak_sub"),)


class WebauthnChallenge(Base):
    """Single-use WebAuthn challenge (consumed atomically, cross-worker).

    ``id`` travels in an HttpOnly cookie; ``subject`` is empty for usernameless
    login and ``<realm_id>:<sub>`` for registration.
    """

    __tablename__ = "webauthn_challenges"

    id = Column(String, primary_key=True)
    purpose = Column(String, nullable=False)
    subject = Column(String, nullable=False, default="")
    challenge = Column(String, nullable=False)  # base64url
    expires_at = Column(UTCDateTime, nullable=False, index=True)
    consumed_at = Column(UTCDateTime, nullable=True)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)


class MtlsClientApp(Base):
    """Inter-app mTLS client identity issued by the self-managed internal CA.

    Private keys stay under ``certs/mtls/clients/<app_name>/`` — never in DB.
    """

    __tablename__ = "mtls_client_apps"
    __table_args__ = (
        UniqueConstraint("app_name", name="uq_mtls_client_apps_app_name"),
        UniqueConstraint("cn", name="uq_mtls_client_apps_cn"),
        CheckConstraint(
            "status IN ('active', 'revoked')",
            name="ck_mtls_client_apps_status",
        ),
    )

    id = Column(Integer, primary_key=True)
    app_name = Column(String, nullable=False, index=True)
    cn = Column(String, nullable=False)
    status = Column(String, nullable=False, default="active")
    serial_number = Column(String, nullable=False)  # hex, for CRL
    valid_until = Column(UTCDateTime, nullable=False)
    issued_at = Column(UTCDateTime, nullable=False, default=utcnow)
    revoked_at = Column(UTCDateTime, nullable=True)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)


class AdminNotificationDismissal(Base):
    """Per-admin dismissed notification keys (reappear if fingerprint changes)."""

    __tablename__ = "admin_notification_dismissals"
    __table_args__ = (
        UniqueConstraint(
            "user_email",
            "item_id",
            name="uq_admin_notif_dismissal_user_item",
        ),
    )

    id = Column(Integer, primary_key=True)
    user_email = Column(String, nullable=False, index=True)
    item_id = Column(String, nullable=False, index=True)
    # Opaque state at dismiss time — if feed fingerprint differs, show again.
    fingerprint = Column(String, nullable=False, default="")
    dismissed_at = Column(UTCDateTime, nullable=False, default=utcnow)


class EncryptionKeyVersion(Base):
    """Metadata for application-vault Fernet key versions (never stores key material)."""

    __tablename__ = "encryption_key_versions"

    id = Column(Integer, primary_key=True)
    version = Column(Integer, unique=True, nullable=False, index=True)
    status = Column(String, nullable=False, default="active")  # active | retired | pending
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    activated_at = Column(UTCDateTime, nullable=True)
    retired_at = Column(UTCDateTime, nullable=True)
    source = Column(String, nullable=True)  # generated | migrated_from_env | rotated


class PendingHost(Base):
    """Unknown Host discovered by bastion-nginx (awaiting admin approval)."""

    __tablename__ = "pending_hosts"

    id = Column(Integer, primary_key=True)
    hostname = Column(String, unique=True, nullable=False, index=True)
    first_seen_at = Column(UTCDateTime, nullable=False, default=utcnow)
    last_seen_at = Column(UTCDateTime, nullable=False, default=utcnow)
    hit_count = Column(Integer, nullable=False, default=1)
    last_client_ip = Column(String, nullable=True)
    last_user_agent = Column(String, nullable=True)
    last_uri = Column(String, nullable=True)
    # pending | approved | rejected
    status = Column(String, nullable=False, default="pending", index=True)
    approved_app_slug = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)


ACTIVESYNC_DEVICE_PENDING = "pending"
ACTIVESYNC_DEVICE_APPROVED = "approved"
ACTIVESYNC_DEVICE_REJECTED = "rejected"
ACTIVESYNC_DEVICE_BLOCKED = "blocked"
ACTIVESYNC_DEVICE_STATUSES: tuple[str, ...] = (
    ACTIVESYNC_DEVICE_PENDING,
    ACTIVESYNC_DEVICE_APPROVED,
    ACTIVESYNC_DEVICE_REJECTED,
    ACTIVESYNC_DEVICE_BLOCKED,
)

# Distinct source IPs kept per device — enough to spot a roaming phone, bounded
# so a mobile client on 4G cannot grow the row without limit.
ACTIVESYNC_DEVICE_MAX_SAMPLE_IPS = 10


class ActiveSyncDevice(Base):
    """Mobile device seen on the EAS path, keyed by the Basic Auth identity.

    ``user_key`` is the only identity available in the hot path (the EAS client
    authenticates with Basic against the upstream, never against Keycloak), so
    it is the source of truth. ``keycloak_user_id`` is filled opportunistically
    outside the hot path and is display-only: a directory miss must never turn
    into a security decision.
    """

    __tablename__ = "activesync_devices"
    __table_args__ = (
        UniqueConstraint(
            "application_id",
            "user_key",
            "device_id",
            name="uq_activesync_device_app_user_device",
        ),
    )

    id = Column(Integer, primary_key=True)
    application_id = Column(
        Integer, ForeignKey(_FK_APPS_ID, ondelete="CASCADE"), nullable=False, index=True
    )

    user_key = Column(String, nullable=False, index=True)
    keycloak_user_id = Column(String, nullable=True, index=True)
    realm_id = Column(Integer, ForeignKey(_FK_REALM_CONFIGS_ID), nullable=True, index=True)

    # Opaque client-generated token — case is significant, never normalized.
    device_id = Column(String, nullable=False, index=True)
    device_type = Column(String, nullable=True)
    friendly_name = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    client_kind = Column(String, nullable=True)

    status = Column(
        String, nullable=False, default=ACTIVESYNC_DEVICE_PENDING, index=True
    )
    # observed | backfill | user | admin
    source = Column(String, nullable=False, default="observed")

    first_seen_at = Column(UTCDateTime, nullable=False, default=utcnow)
    last_seen_at = Column(UTCDateTime, nullable=False, default=utcnow)
    request_count = Column(Integer, nullable=False, default=1)
    last_ip = Column(String, nullable=True)
    sample_source_ips = Column(JSON, nullable=True, default=list)

    decided_by = Column(String, nullable=True)
    decided_at = Column(UTCDateTime, nullable=True)
    decision_note = Column(Text, nullable=True)
    # Admin lock: the owner can never lift this one (stolen phone).
    blocked_by_admin = Column(Boolean, nullable=False, default=False)

    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    updated_at = Column(
        UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow
    )

    app = relationship("App", foreign_keys=[application_id])
    realm = relationship("RealmConfig", foreign_keys=[realm_id])


class IdentityPasswordCache(Base):
    """identite_utilisateur password kept for one portal session, split in two.

    The row holds only the AES-GCM ciphertext; the decryption key is derived
    from a random value that lives in the user's ``HttpOnly`` cookie and from
    the server signing secret. A database dump alone, or a stolen cookie alone,
    yields nothing. Rows die at portal logout, admin disconnect, upstream
    rejection or ``expires_at``.
    """

    __tablename__ = "identity_password_cache"
    __table_args__ = (
        UniqueConstraint(
            "handle", "application_id", name="uq_identity_password_cache_handle_app"
        ),
    )

    id = Column(Integer, primary_key=True)
    # Public half of the browser cookie (the key half never reaches the DB).
    handle = Column(String, nullable=False, index=True)
    application_id = Column(
        Integer, ForeignKey(_FK_APPS_ID, ondelete="CASCADE"), nullable=False, index=True
    )
    # Keycloak subject when known, else e-mail — same key as the identity throttle.
    user_key = Column(String, nullable=False, index=True)
    user_email = Column(String, nullable=True, index=True)
    # Login the password belongs to; bound into the AEAD associated data.
    login_username = Column(String, nullable=False)
    # base64url(nonce || ciphertext)
    ciphertext = Column(Text, nullable=False)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow)
    expires_at = Column(UTCDateTime, nullable=False, index=True)
    last_used_at = Column(UTCDateTime, nullable=True)


ACCESS_REQUEST_STATUSES: tuple[str, ...] = ("pending", "approved", "rejected")


class AccessRequest(Base):
    """Public self-registration request from the login page — awaits admin approval.

    Distinct from PendingUser (first SSO sighting of an already-existing IdP
    account). Approving an AccessRequest runs the bastion account creation
    pipeline into the realm chosen by the admin (not by the requester).
    """

    __tablename__ = "access_requests"

    id = Column(Integer, primary_key=True)
    # Null until admin approval assigns the target realm.
    realm_id = Column(
        Integer, ForeignKey(_FK_REALM_CONFIGS_ID), nullable=True, index=True
    )
    username = Column(String, nullable=False)
    email = Column(String, nullable=False, index=True)
    first_name = Column(String, nullable=True)
    last_name = Column(String, nullable=True)
    organization = Column(String, nullable=True)
    message = Column(Text, nullable=True)
    client_ip = Column(String, nullable=True)
    # pending | approved | rejected
    status = Column(String, nullable=False, default="pending", index=True)
    bastion_account_id = Column(
        Integer, ForeignKey("bastion_accounts.id"), nullable=True
    )
    reviewed_by = Column(String, nullable=True)
    reviewed_at = Column(UTCDateTime, nullable=True)
    review_notes = Column(Text, nullable=True)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)

    realm = relationship("RealmConfig", foreign_keys=[realm_id])
    bastion_account = relationship("BastionAccount", foreign_keys=[bastion_account_id])


class PendingUser(Base):
    """First SSO sighting of a user — admin review queue (does not block login)."""

    __tablename__ = "pending_users"

    id = Column(Integer, primary_key=True)
    user_email = Column(String, unique=True, nullable=False, index=True)
    username = Column(String, nullable=True)
    realm_slug = Column(String, nullable=False)
    first_seen_at = Column(UTCDateTime, nullable=False, default=utcnow)
    last_seen_at = Column(UTCDateTime, nullable=False, default=utcnow)
    hit_count = Column(Integer, nullable=False, default=1)
    last_client_ip = Column(String, nullable=True)
    # pending | approved | rejected
    status = Column(String, nullable=False, default="pending", index=True)
    notes = Column(Text, nullable=True)
    reviewed_by = Column(String, nullable=True)
    reviewed_at = Column(UTCDateTime, nullable=True)
    updated_at = Column(UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow)


class DependencySnapshot(Base):
    """Inventory of Python / npm packages with local vs registry versions."""

    __tablename__ = "dependency_snapshots"
    __table_args__ = (
        UniqueConstraint("ecosystem", "name", name="uq_dependency_ecosystem_name"),
    )

    id = Column(Integer, primary_key=True)
    ecosystem = Column(String, nullable=False, index=True)  # python | npm
    name = Column(String, nullable=False)
    declared_version = Column(String, nullable=True)  # constraint from manifest (^x / >=y)
    current_version = Column(String, nullable=False)  # installed / locked
    latest_version = Column(String, nullable=True)
    dep_type = Column(String, nullable=False, default="runtime")  # runtime | dev
    # True = declared in pyproject.toml / package.json; False = npm lockfile transitive
    is_direct = Column(Boolean, nullable=False, default=True)
    status = Column(String, nullable=False, default="unknown")
    # up_to_date | outdated_patch | outdated_minor | outdated_major | unknown
    last_checked_at = Column(UTCDateTime, nullable=True)
    check_error = Column(String, nullable=True)
    # e.g. unlocked constraint when npm lockfile is missing
    notes = Column(String, nullable=True)


class LlmInsight(Base):
    """Output of the optional LLM assistant — never a source of truth.

    Stored apart from the record it is about (``subject_type`` / ``subject_id``),
    which stays untouched. ``status`` tracks the human decision on proposals:
    ``info`` (read-only explanation), ``proposed`` → ``accepted`` | ``rejected``.
    """

    __tablename__ = "llm_insights"
    __table_args__ = (
        Index("ix_llm_insights_subject", "kind", "subject_type", "subject_id"),
    )

    id = Column(Integer, primary_key=True)
    kind = Column(String(64), nullable=False, index=True)
    subject_type = Column(String(64), nullable=False)
    subject_id = Column(String(255), nullable=False)
    status = Column(String(16), nullable=False, default="info", index=True)
    payload = Column(JSON, nullable=False, default=dict)
    model = Column(String(128), nullable=True)
    prompt_sha256 = Column(String(64), nullable=True)
    generated_by = Column(String(64), nullable=False, default="llm")
    requested_by = Column(String, nullable=True)
    created_at = Column(UTCDateTime, nullable=False, default=utcnow, index=True)
    decided_by = Column(String, nullable=True)
    decided_at = Column(UTCDateTime, nullable=True)
    decision_note = Column(Text, nullable=True)


# --- Ticketing (incident desk) -------------------------------------------------

TICKET_STATUSES = ("open", "in_progress", "waiting_user", "resolved", "closed")
TICKET_PRIORITIES = ("low", "normal", "high", "critical")


class TicketingSettings(Base):
    """Singleton (id=1): incident desk switches, default recipients, Slack link.

    Slack secrets (webhook URL, bot token, signing secret) are Fernet-encrypted
    like the other integration secrets.
    """

    __tablename__ = "ticketing_settings"

    id = Column(Integer, primary_key=True, default=1)
    enabled = Column(Boolean, nullable=False, default=False)
    # Newline / comma separated e-mails notified for every new ticket.
    default_recipients = Column(Text, nullable=True)
    notify_requester = Column(Boolean, nullable=False, default=True)
    # off | webhook (one-way notifications) | bot (threads + replies from Slack)
    slack_mode = Column(String(16), nullable=False, default="off")
    slack_webhook_url_encrypted = Column(Text, nullable=True)
    slack_bot_token_encrypted = Column(Text, nullable=True)
    slack_signing_secret_encrypted = Column(Text, nullable=True)
    slack_channel_id = Column(String(64), nullable=True)
    slack_last_test_at = Column(UTCDateTime, nullable=True)
    slack_last_test_ok = Column(Boolean, nullable=True)
    slack_last_test_error = Column(Text, nullable=True)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)
    updated_by = Column(String, nullable=True)


class TicketCategory(Base):
    """Admin-defined incident category with its own recipients / Slack channel."""

    __tablename__ = "ticket_categories"

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    # Extra recipients for this category (added to the default ones).
    recipients = Column(Text, nullable=True)
    # Overrides TicketingSettings.slack_channel_id in bot mode.
    slack_channel_id = Column(String(64), nullable=True)
    default_priority = Column(String(16), nullable=False, default="normal")
    enabled = Column(Boolean, nullable=False, default=True)
    sort_order = Column(Integer, nullable=False, default=0)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)


class Ticket(Base):
    """Incident declared by a portal user."""

    __tablename__ = "tickets"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'in_progress', 'waiting_user', 'resolved', 'closed')",
            name="ck_tickets_status",
        ),
        CheckConstraint(
            "priority IN ('low', 'normal', 'high', 'critical')",
            name="ck_tickets_priority",
        ),
        Index("ix_tickets_requester_email_status", "requester_email", "status"),
        Index("ix_tickets_slack_thread", "slack_channel_id", "slack_thread_ts"),
    )

    id = Column(Integer, primary_key=True)
    category_id = Column(
        Integer, ForeignKey("ticket_categories.id", ondelete="SET NULL"), nullable=True
    )
    app_id = Column(Integer, ForeignKey(_FK_APPS_ID, ondelete="SET NULL"), nullable=True)
    subject = Column(String(200), nullable=False)
    status = Column(String(16), nullable=False, default="open", index=True)
    priority = Column(String(16), nullable=False, default="normal")
    requester_email = Column(String, nullable=False, index=True)
    requester_username = Column(String, nullable=True)
    requester_name = Column(String, nullable=True)
    requester_keycloak_id = Column(String, nullable=True, index=True)
    assignee = Column(String, nullable=True)
    slack_channel_id = Column(String(64), nullable=True)
    slack_thread_ts = Column(String(32), nullable=True)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False, index=True)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)
    last_message_at = Column(UTCDateTime, default=utcnow, nullable=False)
    resolved_at = Column(UTCDateTime, nullable=True)
    closed_at = Column(UTCDateTime, nullable=True)

    category = relationship("TicketCategory", foreign_keys=[category_id])
    app = relationship("App", foreign_keys=[app_id])
    messages = relationship(
        "TicketMessage",
        back_populates="ticket",
        cascade=_REL_ALL_DELETE_ORPHAN,
        order_by="TicketMessage.id",
    )

    @property
    def reference(self) -> str:
        return f"INC-{self.id:05d}" if self.id else "INC-?"


class TicketMessage(Base):
    """One chat line on a ticket (requester, agent, Slack reply or system event)."""

    __tablename__ = "ticket_messages"
    __table_args__ = (
        Index("ix_ticket_messages_ticket_id_id", "ticket_id", "id"),
        UniqueConstraint("ticket_id", "slack_ts", name="uq_ticket_messages_slack_ts"),
    )

    id = Column(Integer, primary_key=True)
    ticket_id = Column(
        Integer, ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False
    )
    # requester | agent | slack | system
    author_kind = Column(String(16), nullable=False)
    author_name = Column(String, nullable=True)
    author_email = Column(String, nullable=True)
    body = Column(Text, nullable=False)
    slack_ts = Column(String(32), nullable=True)
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)

    ticket = relationship("Ticket", back_populates="messages")
