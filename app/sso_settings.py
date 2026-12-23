"""Portal configuration via environment variables."""

from datetime import datetime, timezone
from functools import lru_cache
from typing import Annotated, Any

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from app.ip_cidrs import DEFAULT_RFC1918_CIDRS, DEFAULT_TRUSTED_PROXY_CIDRS


def _parse_csv_or_json_list(value: Any, default: list[str]) -> list[str]:
    if value is None:
        return default
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if not isinstance(value, str):
        return default
    stripped = value.strip()
    if not stripped:
        return default
    if stripped.startswith("["):
        import json

        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]
    return [part.strip() for part in stripped.split(",") if part.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
        populate_by_name=True,
    )

    # development | test | production — used for fail-closed secret checks.
    # No prior env detector existed in this repo; PORTAL_ENVIRONMENT is the canonical name.
    environment: str = Field(
        default="development",
        validation_alias=AliasChoices(
            "PORTAL_ENVIRONMENT",
            "ENVIRONMENT",
            "environment",
        ),
    )

    portal_domain: str = Field(
        default="portal.example.com",
        validation_alias=AliasChoices("PORTAL_DOMAIN", "portal_domain"),
    )
    sso_portal_default_realm_slug: str = Field(
        default="default",
        validation_alias=AliasChoices(
            "SSO_PORTAL_DEFAULT_REALM_SLUG",
            "PORTAL_DEFAULT_REALM_SLUG",
            "sso_portal_default_realm_slug",
        ),
    )

    vault_portal_internal_token: str = Field(
        default="",
        validation_alias=AliasChoices(
            "VAULT_PORTAL_INTERNAL_TOKEN",
            "PORTAL_INTERNAL_TOKEN",
            "vault_portal_internal_token",
        ),
    )
    # S7: HMAC base for CSRF / flash / MFA cookies — must differ from
    # VAULT_PORTAL_INTERNAL_TOKEN. Empty → generated once into portal_settings.
    portal_signing_secret: str = Field(
        default="",
        validation_alias=AliasChoices("PORTAL_SIGNING_SECRET", "portal_signing_secret"),
    )

    # ALTCHA PoW captcha HMAC (empty → derived from vault_portal_internal_token).
    altcha_hmac_key: str = Field(
        default="",
        validation_alias=AliasChoices(
            "ALTCHA_HMAC_KEY",
            "altcha_hmac_key",
        ),
    )
    # PoW search space upper bound (higher = harder for bots, slower for users).
    altcha_max_number: int = Field(
        default=100_000,
        validation_alias=AliasChoices(
            "ALTCHA_MAX_NUMBER",
            "altcha_max_number",
        ),
    )
    # HMAC key for bg_session JWT — must NOT be the Bearer internal token.
    breakglass_jwt_secret: str = Field(
        default="",
        validation_alias=AliasChoices(
            "BREAKGLASS_JWT_SECRET",
            "breakglass_jwt_secret",
        ),
    )
    # Temporary: accept cookies signed with VAULT_PORTAL_INTERNAL_TOKEN during migration.
    # Forced off when environment=production (see model_validator).
    breakglass_jwt_secret_fallback_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "BREAKGLASS_JWT_SECRET_FALLBACK_ENABLED",
            "breakglass_jwt_secret_fallback_enabled",
        ),
    )
    # HMAC for robotic session-cookie hop — distinct from VAULT_PORTAL_INTERNAL_TOKEN.
    session_hop_secret: str = Field(
        default="",
        validation_alias=AliasChoices(
            "SESSION_HOP_SECRET",
            "session_hop_secret",
        ),
    )
    # Native OIDC session JWT (bastion_session cookie) — NEVER reuse break-glass
    # or VAULT_PORTAL_INTERNAL_TOKEN (see model_validator ensure_oidc_session_secret).
    oidc_session_jwt_secret: str = Field(
        default="",
        validation_alias=AliasChoices(
            "OIDC_SESSION_JWT_SECRET",
            "oidc_session_jwt_secret",
        ),
    )
    oidc_session_cookie_name: str = Field(
        default="bastion_session",
        validation_alias=AliasChoices(
            "OIDC_SESSION_COOKIE_NAME",
            "oidc_session_cookie_name",
        ),
    )
    # Seconds — aligned with oauth2-proxy cookie_expire (12h).
    oidc_session_max_age: int = Field(
        default=12 * 3600,
        validation_alias=AliasChoices(
            "OIDC_SESSION_MAX_AGE",
            "oidc_session_max_age",
        ),
    )
    # identite_utilisateur password cache lifetime (seconds) — capped at
    # oidc_session_max_age so it never outlives a portal session by design.
    identity_password_cache_ttl: int = Field(
        default=10 * 3600,
        validation_alias=AliasChoices(
            "IDENTITY_PASSWORD_CACHE_TTL",
            "identity_password_cache_ttl",
        ),
    )
    oidc_session_jwt_audience: str = Field(
        default="bastion-portal",
        validation_alias=AliasChoices(
            "OIDC_SESSION_JWT_AUDIENCE",
            "oidc_session_jwt_audience",
        ),
    )
    oidc_session_jwt_audience_strict: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "OIDC_SESSION_JWT_AUDIENCE_STRICT",
            "oidc_session_jwt_audience_strict",
        ),
    )
    breakglass_jwt_audience: str = Field(
        default="bastion-breakglass",
        validation_alias=AliasChoices(
            "BREAKGLASS_JWT_AUDIENCE",
            "breakglass_jwt_audience",
        ),
    )
    breakglass_jwt_audience_strict: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "BREAKGLASS_JWT_AUDIENCE_STRICT",
            "breakglass_jwt_audience_strict",
        ),
    )
    # Progressive cutover — prefer Admin UI toggle on RealmConfig; CSV is ops bootstrap.
    # Example: OIDC_NATIVE_SESSION_ENABLED_REALMS=pilot-clients,sandbox
    oidc_native_session_enabled_realms: str = Field(
        default="",
        validation_alias=AliasChoices(
            "OIDC_NATIVE_SESSION_ENABLED_REALMS",
            "oidc_native_session_enabled_realms",
        ),
    )
    # Passkey (passwordless) sign-in pilot — same OR semantics as the CSV above
    # with ``RealmConfig.passkey_login_enabled``. Example: PASSKEY_LOGIN_ENABLED_REALMS=pilot
    passkey_login_enabled_realms: str = Field(
        default="",
        validation_alias=AliasChoices(
            "PASSKEY_LOGIN_ENABLED_REALMS",
            "passkey_login_enabled_realms",
        ),
    )
    vault_sso_portal_oidc_client_secret: str = Field(
        default="",
        validation_alias=AliasChoices(
            "VAULT_SSO_PORTAL_OIDC_CLIENT_SECRET",
            "OIDC_CLIENT_SECRET",
            "vault_sso_portal_oidc_client_secret",
        ),
    )
    vault_portal_vault_fernet_key: str = Field(
        default="",
        validation_alias=AliasChoices(
            "VAULT_PORTAL_VAULT_FERNET_KEY",
            "PORTAL_VAULT_FERNET_KEY",
            "vault_portal_vault_fernet_key",
        ),
    )
    portal_secret_encryption_key: str = Field(
        default="",
        validation_alias=AliasChoices(
            "PORTAL_SECRET_ENCRYPTION_KEY",
            "portal_secret_encryption_key",
        ),
    )
    # SQLCipher file-level key (32-byte hex). Distinct from Fernet column key.
    # Prefer keys/db_encryption.key; env used for bootstrap / migration to file.
    vault_portal_db_encryption_key: str = Field(
        default="",
        validation_alias=AliasChoices(
            "VAULT_PORTAL_DB_ENCRYPTION_KEY",
            "vault_portal_db_encryption_key",
        ),
    )

    database_url: str = Field(
        default="sqlite:///var/lib/sso-portal/portal.db",
        validation_alias=AliasChoices("DATABASE_URL", "database_url"),
    )
    exports_dir: str = Field(
        default="./exports",
        validation_alias=AliasChoices("EXPORTS_DIR", "NGINX_EXPORT_DIR", "exports_dir"),
    )
    # Per-client-IP rate limit of the generated public_proxy vhosts (no bastion
    # auth in front of them). Requests per second + burst; rps=0 disables it.
    public_proxy_rate_limit_rps: int = Field(
        default=20,
        ge=0,
        validation_alias=AliasChoices(
            "PUBLIC_PROXY_RATE_LIMIT_RPS", "public_proxy_rate_limit_rps"
        ),
    )
    public_proxy_rate_limit_burst: int = Field(
        default=100,
        ge=1,
        validation_alias=AliasChoices(
            "PUBLIC_PROXY_RATE_LIMIT_BURST", "public_proxy_rate_limit_burst"
        ),
    )
    # Hot store role password. Same variable the compose ``postgres`` service
    # uses as POSTGRES_PASSWORD, so both ends derive from one value: the
    # entrypoint re-applies it to the role on every start, and the app connects
    # with it. Splitting the two is what silently breaks authentication.
    hot_store_pg_password: str = Field(
        default="",
        validation_alias=AliasChoices(
            "HOT_STORE_PG_PASSWORD", "hot_store_pg_password"
        ),
    )
    # Persistent data root (SQLite, exports, uploads). Docker: /var/lib/sso-portal.
    portal_data_dir: str = Field(
        default="./data/sso-portal",
        validation_alias=AliasChoices(
            "PORTAL_DATA_DIR",
            "portal_data_dir",
        ),
    )
    # Shared with bastion-nginx /var/log/nginx/apps (per-app access logs).
    # Empty → {portal_data_dir}/nginx-logs
    nginx_app_logs_dir: str = Field(
        default="",
        validation_alias=AliasChoices(
            "NGINX_APP_LOGS_DIR",
            "nginx_app_logs_dir",
        ),
    )
    # HTTP-01 challenge webroot (shared volume with nginx :80 acme-challenge).
    acme_challenge_webroot: str = Field(
        default="/var/www/acme-challenge",
        validation_alias=AliasChoices(
            "ACME_CHALLENGE_WEBROOT",
            "acme_challenge_webroot",
        ),
    )
    # WAF dashboard geolocation (ip-api.com free tier — HTTP batch, 15 req/min).
    ip_geoloc_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices("IP_GEOLOC_ENABLED", "ip_geoloc_enabled"),
    )
    ip_geoloc_base_url: str = Field(
        # Free tier is HTTP-only (Pro HTTPS via env override).
        default="http://ip-api.com",  # NOSONAR python:S5332
        validation_alias=AliasChoices("IP_GEOLOC_BASE_URL", "ip_geoloc_base_url"),
    )
    ip_geoloc_lang: str = Field(
        default="fr",
        validation_alias=AliasChoices("IP_GEOLOC_LANG", "ip_geoloc_lang"),
    )
    ip_geoloc_cache_ttl_hours: int = Field(
        default=168,
        validation_alias=AliasChoices(
            "IP_GEOLOC_CACHE_TTL_HOURS",
            "ip_geoloc_cache_ttl_hours",
        ),
    )
    # Dedicated blob root for catalogue files (empty → {portal_data_dir}/private/files).
    files_storage_dir: str = Field(
        default="",
        validation_alias=AliasChoices(
            "FILES_STORAGE_DIR",
            "files_storage_dir",
        ),
    )
    file_encryption_chunk_size: int = Field(
        default=1_048_576,
        validation_alias=AliasChoices(
            "FILE_ENCRYPTION_CHUNK_SIZE",
            "file_encryption_chunk_size",
        ),
    )
    # Application-managed Fernet key directory. Empty → {portal_data_dir}/keys
    vault_keys_dir: str = Field(
        default="",
        validation_alias=AliasChoices(
            "VAULT_KEYS_DIR",
            "vault_keys_dir",
        ),
    )
    vault_key_rotation_days_default: int = Field(
        default=180,
        validation_alias=AliasChoices(
            "VAULT_KEY_ROTATION_DAYS",
            "vault_key_rotation_days",
        ),
    )

    # Admin MFA enforcement (Phase B) — grace then hard redirect to enrollment.
    mfa_enforcement_required: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "MFA_ENFORCEMENT_REQUIRED",
            "mfa_enforcement_required",
        ),
    )
    # ISO-8601 date/datetime (UTC). Empty → unset (no deadline until configured).
    mfa_enforcement_pivot_date: datetime | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "MFA_ENFORCEMENT_PIVOT_DATE",
            "mfa_enforcement_pivot_date",
        ),
    )
    mfa_enforcement_grace_days: int = Field(
        default=7,
        validation_alias=AliasChoices(
            "MFA_ENFORCEMENT_GRACE_DAYS",
            "mfa_enforcement_grace_days",
        ),
    )
    # Nginx limit_req 429 access log (sensor → progressive SecurityBan).
    nginx_rate_limit_log_path: str = Field(
        default="",
        validation_alias=AliasChoices(
            "NGINX_RATE_LIMIT_LOG_PATH",
            "nginx_rate_limit_log_path",
        ),
    )

    @field_validator("mfa_enforcement_pivot_date", mode="before")
    @classmethod
    def _parse_mfa_pivot_date(cls, value: Any) -> datetime | None:
        if value is None or value == "":
            return None
        if isinstance(value, datetime):
            return (
                value
                if value.tzinfo
                else value.replace(tzinfo=timezone.utc)
            )
        text = str(value).strip()
        if not text:
            return None
        # Accept YYYY-MM-DD or full ISO.
        if len(text) == 10 and text[4] == "-" and text[7] == "-":
            text = text + "T00:00:00+00:00"
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    subdomain_sso_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("SUBDOMAIN_SSO_ENABLED", "subdomain_sso_enabled"),
    )
    subdomain_auth_enabled: bool = False

    oauth2_proxy_default_url: str = Field(
        default="http://127.0.0.1:4180",
        validation_alias=AliasChoices("OAUTH2_PROXY_DEFAULT_URL", "oauth2_proxy_default_url"),
    )

    oauth2_proxy_port_min: int = Field(
        default=4180,
        validation_alias=AliasChoices("OAUTH2_PROXY_PORT_MIN", "oauth2_proxy_port_min"),
    )
    oauth2_proxy_port_max: int = Field(
        default=4299,
        validation_alias=AliasChoices("OAUTH2_PROXY_PORT_MAX", "oauth2_proxy_port_max"),
    )
    oauth2_core_static_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "OAUTH2_CORE_STATIC_ENABLED",
            "oauth2_core_static_enabled",
        ),
    )
    # loopback = bare-metal (127.0.0.1:port) ; docker = service DNS oauth2-proxy-{slug}:4180
    oauth2_proxy_network_mode: str = Field(
        default="loopback",
        validation_alias=AliasChoices(
            "OAUTH2_PROXY_NETWORK_MODE",
            "oauth2_proxy_network_mode",
        ),
    )
    # Emergency only: oauth2-proxy skips TLS verify toward OIDC issuer (Keycloak).
    # Prefer fixing Keycloak HTTPS / ACME for the IdP FQDN instead.
    oauth2_ssl_insecure_skip_verify: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "OAUTH2_SSL_INSECURE_SKIP_VERIFY",
            "oauth2_ssl_insecure_skip_verify",
        ),
    )

    # Shared flag for optional LAN auth shortcuts. Default false.
    # Portal /internal/oauth2-auth never applies this bypass; subdomain may when true.
    rfc1918_bypass_enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "RFC1918_BYPASS_ENABLED",
            "PORTAL_RFC1918_BYPASS_AUTH",
            "rfc1918_bypass_enabled",
        ),
    )
    rfc1918_cidrs: Annotated[list[str], NoDecode] = Field(
        default=list(DEFAULT_RFC1918_CIDRS)
    )
    # Perf — seconds bastion-nginx may reuse an authenticated ALLOW from
    # /internal/subdomain-auth (X-Accel-Expires → proxy_cache subdomain_auth).
    # Cache key = vhost + client IP + exact Cookie jar, so only the same session
    # hits it; revocation (logout, AccessGrant removed) applies within this
    # window. 0 = every request re-checked by FastAPI (pre-cache behaviour).
    subdomain_auth_cache_seconds: int = Field(
        default=10,
        ge=0,
        le=300,
        validation_alias=AliasChoices(
            "SUBDOMAIN_AUTH_CACHE_SECONDS",
            "subdomain_auth_cache_seconds",
        ),
    )
    # Perf — idle keep-alive (seconds) of the generated upstream{} toward CrushFTP
    # apps: reuses TCP+TLS instead of a full handshake per request. Keep it below
    # CrushFTP's own idle timeout (a POST on a socket the upstream just closed is
    # not retried → 502). 0 = no upstream{} (one connection per request).
    crushftp_upstream_keepalive_seconds: int = Field(
        default=10,
        ge=0,
        le=300,
        validation_alias=AliasChoices(
            "CRUSHFTP_UPSTREAM_KEEPALIVE_SECONDS",
            "crushftp_upstream_keepalive_seconds",
        ),
    )
    # TCP peers allowed to set X-Real-IP / X-Forwarded-For (nginx-bastion → FastAPI).
    # Do NOT include the public Internet or the DMZ reverse alone — only the hop
    # that terminates TLS toward the app (docker vpcbr / loopback).
    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(
        default=list(DEFAULT_TRUSTED_PROXY_CIDRS),
        validation_alias=AliasChoices(
            "TRUSTED_PROXY_CIDRS",
            "trusted_proxy_cidrs",
        ),
    )

    portal_admin_groups: Annotated[list[str], NoDecode] = Field(
        default=["portal-admins", "bastion-admins"]
    )

    health_probe_interval_minutes: int = Field(
        default=5,
        validation_alias=AliasChoices(
            "HEALTH_PROBE_INTERVAL_MINUTES",
            "health_probe_interval_minutes",
        ),
    )
    health_probe_leader: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "HEALTH_PROBE_LEADER",
            "health_probe_leader",
        ),
    )

    log_level: str = Field(
        default="INFO",
        validation_alias=AliasChoices("LOG_LEVEL", "log_level"),
    )
    log_format: str = Field(
        default="text",
        validation_alias=AliasChoices("LOG_FORMAT", "log_format"),
    )

    # SSE timeout for /admin/logs live streams (audit + container tail).
    admin_logs_sse_timeout_seconds: int = Field(
        default=1800,
        validation_alias=AliasChoices(
            "ADMIN_LOGS_SSE_TIMEOUT_SECONDS",
            "admin_logs_sse_timeout_seconds",
        ),
    )

    # Optional LLM assistant (Ollama, local or remote). Driven by the admin
    # toggle (PortalSettings.llm_enabled, off by default) and the connection set
    # in Admin → Configuration → Assistant IA. LLM_ENABLED=false is an ops kill
    # switch: no DB read, no socket. Unset (None) = follow the admin toggle.
    # OLLAMA_URL / LLM_MODEL are only defaults when the UI leaves them empty.
    llm_enabled: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("LLM_ENABLED", "llm_enabled"),
    )
    ollama_url: str = Field(
        default="http://127.0.0.1:11434",
        validation_alias=AliasChoices("OLLAMA_URL", "ollama_url"),
    )
    llm_model: str = Field(
        default="qwen3:14b",
        validation_alias=AliasChoices("LLM_MODEL", "llm_model"),
    )
    llm_connect_timeout_s: float = Field(
        default=2.0,
        validation_alias=AliasChoices("LLM_CONNECT_TIMEOUT_S", "llm_connect_timeout_s"),
    )
    llm_timeout_s: float = Field(
        default=45.0,
        validation_alias=AliasChoices("LLM_TIMEOUT_S", "llm_timeout_s"),
    )
    # Ollama context window (tokens). Its default is small and silently truncates prompts.
    llm_num_ctx: int = Field(
        default=8192,
        validation_alias=AliasChoices("LLM_NUM_CTX", "llm_num_ctx"),
    )
    llm_max_concurrency: int = Field(
        default=1,
        validation_alias=AliasChoices("LLM_MAX_CONCURRENCY", "llm_max_concurrency"),
    )
    llm_breaker_failures: int = Field(
        default=3,
        validation_alias=AliasChoices("LLM_BREAKER_FAILURES", "llm_breaker_failures"),
    )
    llm_breaker_cooldown_s: float = Field(
        default=300.0,
        validation_alias=AliasChoices("LLM_BREAKER_COOLDOWN_S", "llm_breaker_cooldown_s"),
    )

    @field_validator("portal_admin_groups", mode="before")
    @classmethod
    def parse_portal_admin_groups(cls, value: Any) -> list[str]:
        return _parse_csv_or_json_list(
            value,
            default=["portal-admins", "bastion-admins"],
        )

    @field_validator("rfc1918_cidrs", mode="before")
    @classmethod
    def parse_rfc1918_cidrs(cls, value: Any) -> list[str]:
        return _parse_csv_or_json_list(
            value,
            default=list(DEFAULT_RFC1918_CIDRS),
        )

    @field_validator("trusted_proxy_cidrs", mode="before")
    @classmethod
    def parse_trusted_proxy_cidrs(cls, value: Any) -> list[str]:
        return _parse_csv_or_json_list(
            value,
            default=list(DEFAULT_TRUSTED_PROXY_CIDRS),
        )

    @field_validator("environment", mode="before")
    @classmethod
    def normalize_environment(cls, value: Any) -> str:
        raw = str(value or "development").strip().lower()
        if raw in ("prod", "production"):
            return "production"
        if raw in ("test", "testing", "pytest"):
            return "test"
        if raw in ("dev", "development", "local"):
            return "development"
        return raw or "development"

    @model_validator(mode="after")
    def ensure_oidc_session_secret(self) -> "Settings":
        """Reject shared secrets; do not mint an ephemeral HMAC here.

        Auto-minting on every process start invalidated ``bastion_session`` after
        each container rebuild while ``OidcSession`` rows stayed in SQLite
        (sessions UI still REGISTRE → forced SSO re-login). Persist via
        ``ensure_portal_runtime_secrets`` / ``resolve_oidc_session_jwt_secret``.
        """
        forbidden = {
            (self.breakglass_jwt_secret or "").strip(),
            (self.vault_portal_internal_token or "").strip(),
            (self.session_hop_secret or "").strip(),
        }
        forbidden.discard("")
        current = (self.oidc_session_jwt_secret or "").strip()
        if current and current in forbidden:
            object.__setattr__(self, "oidc_session_jwt_secret", "")
        return self

    @model_validator(mode="after")
    def reject_shared_signing_secret(self) -> "Settings":
        """S7: one leaked secret must not both authenticate nginx and sign cookies."""
        signing = (self.portal_signing_secret or "").strip()
        token = (self.vault_portal_internal_token or "").strip()
        if signing and token and signing == token:
            raise ValueError(
                "PORTAL_SIGNING_SECRET must differ from VAULT_PORTAL_INTERNAL_TOKEN"
            )
        return self

    @model_validator(mode="after")
    def enforce_production_secrets(self) -> "Settings":
        """Production: never fall back to VAULT_PORTAL_INTERNAL_TOKEN for JWT.

        HMAC values may live in SQLite (``ensure_portal_runtime_secrets``) rather
        than ``.env`` — lifespan fails closed if hop secret is still missing after
        ensure. Env SESSION_HOP_SECRET / BREAKGLASS_JWT_SECRET remain optional
        overrides (pytest / emergency / env).
        """
        if self.environment != "production":
            return self
        object.__setattr__(self, "breakglass_jwt_secret_fallback_enabled", False)
        return self

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def is_test(self) -> bool:
        return self.environment == "test"


@lru_cache
def get_settings() -> Settings:
    return Settings()
