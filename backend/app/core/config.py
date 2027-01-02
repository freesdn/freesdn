# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Core Settings Configuration
==========================================

Uses Pydantic Settings for environment variable management with validation.
Supports .env files and environment variable overrides.
"""

import os
from functools import lru_cache
from uuid import UUID

from pydantic import Field, PostgresDsn, RedisDsn, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Version + license come from the one source of truth in app/__init__.py.
# Importing the bare package is cheap (it only defines these constants) so this
# introduces no import cycle.
from app import __license__ as _APP_LICENSE
from app import __version__ as _APP_VERSION


class Settings(BaseSettings):
    """Application settings with environment variable support."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ===========================================
    # Application Settings
    # ===========================================
    APP_NAME: str = "FreeSDN"
    APP_VERSION: str = _APP_VERSION
    APP_LICENSE: str = _APP_LICENSE
    DEBUG: bool = False
    ENVIRONMENT: str = "development"  # development, staging, production

    # API Settings
    API_V1_PREFIX: str = "/api/v1"

    # Durable agent release storage. The managed directory is separate from
    # legacy flat files; startup never adopts/chmods an existing unmarked root.
    # These are physical-resource/history bounds, independent of SaaS quotas.
    FREESDN_AGENT_RELEASE_DIR: str = "/var/lib/freesdn/agent-releases"
    FREESDN_AGENT_MANAGED_RELEASE_DIR: str = ""
    FREESDN_AGENT_RELEASE_GLOBAL_HISTORY_LIMIT: int = 10000
    FREESDN_AGENT_RELEASE_ORG_HISTORY_LIMIT: int = 2000
    FREESDN_AGENT_RELEASE_GLOBAL_BYTE_LIMIT: int = 50 * 1024**3
    FREESDN_AGENT_RELEASE_ORG_BYTE_LIMIT: int = 10 * 1024**3

    @field_validator(
        "FREESDN_AGENT_RELEASE_GLOBAL_HISTORY_LIMIT",
        "FREESDN_AGENT_RELEASE_ORG_HISTORY_LIMIT",
        "FREESDN_AGENT_RELEASE_GLOBAL_BYTE_LIMIT",
        "FREESDN_AGENT_RELEASE_ORG_BYTE_LIMIT",
        mode="before",
    )
    @classmethod
    def _release_budget_integer(cls, value: object) -> int:
        # Accept canonical decimal environment values, never bools, floats,
        # signs, exponent notation or coercion/truncation of a caller value.
        if type(value) is str and 1 <= len(value) <= 19 and value.isascii() and value.isdecimal():
            if value != "0" and value[0] != "0":
                value = int(value)
        if type(value) is not int or not 1 <= value <= 9223372036854775807:
            raise ValueError("Release budgets require positive bounded decimal integers")
        return value

    @model_validator(mode="after")
    def _release_runtime_policy(self) -> "Settings":
        from app.core.agent_release_runtime_policy import ReleaseRuntimePolicy
        from app.core.agent_release_storage_root import ReleaseStorageUnavailable

        try:
            ReleaseRuntimePolicy.from_settings(self)
        except ReleaseStorageUnavailable as error:
            raise ValueError(str(error)) from None
        return self

    # Public base URL — the externally-reachable URL for this FreeSDN instance.
    # Set to your production domain in deployment (e.g., "https://freesdn.example.com").
    # Used to build agent WebSocket URLs and other external-facing links.
    PUBLIC_BASE_URL: str = "http://localhost:8000"

    # ===========================================
    # Multi-tenancy / SaaS
    # ===========================================
    # Per-organization tier QUOTAS (max sites/devices/users/controllers/...).
    # OFF by default: a self-hosted FreeSDN install is unlimited — the tier
    # ladder is a SaaS monetization construct and must not gate someone who
    # owns the deployment (e.g. capping a self-hoster at 1 site). A SaaS
    # operator running FreeSDN multi-tenant can opt IN by setting
    # FREESDN_ENFORCE_ORG_QUOTAS=true and assigning each org a tier via
    # ``organization.settings["tier"]``.
    ENFORCE_ORG_QUOTAS: bool = False

    # ===========================================
    # Security Settings
    # ===========================================
    SECRET_KEY: str = ""  # Required — set via FREESDN_SECRET_KEY env var
    # Optional separate signing key. Empty preserves existing installations;
    # once configured, ONLY this key validates JWTs (no legacy-key fallback).
    # Rotate this for disaster recovery, never the credential encryption key.
    JWT_SIGNING_KEY: str = Field(default="", repr=False)
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 14
    # "Remember me" opt-in at login extends the refresh window (and thus how
    # long the session survives without re-authentication) to this many days.
    # Defaults to 30 (matches the login UI copy). Revocation is unaffected —
    # only the expiry changes: a password change / logout-all (token_version
    # bump) and a per-device logout (UserSession.revoked_at) still end a
    # remember-me session immediately.
    REMEMBER_ME_REFRESH_TOKEN_EXPIRE_DAYS: int = 30

    # Password Requirements
    PASSWORD_MIN_LENGTH: int = 12
    PASSWORD_REQUIRE_UPPERCASE: bool = True
    PASSWORD_REQUIRE_LOWERCASE: bool = True
    PASSWORD_REQUIRE_DIGIT: bool = True
    PASSWORD_REQUIRE_SPECIAL: bool = True

    # Credential encryption salt — set via FREESDN_ENCRYPTION_SALT env var
    ENCRYPTION_SALT: str = ""

    # Self-registration (disabled by default for security)
    ALLOW_REGISTRATION: bool = False

    # CORS
    CORS_ORIGINS: list[str] = ["http://localhost:3000", "http://localhost:5173"]

    # ===========================================
    # Database Settings
    # ===========================================
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "freesdn"
    POSTGRES_PASSWORD: str = ""
    POSTGRES_DB: str = "freesdn"

    # Connection Pool — sized for 1000+ devices / 50+ controllers
    DB_POOL_SIZE: int = 20
    DB_MAX_OVERFLOW: int = 30
    DB_POOL_TIMEOUT: int = 30

    # Computed database URL
    DATABASE_URL: PostgresDsn | None = None

    # Durable automation runs record their leases, steps and results on connections
    # of their own (app/db/session.py ``run_engine``): RUN_DB_RESERVED of them are
    # opened once and held, so a database that refuses new connections, or pools that
    # actions' handlers hold, cannot starve a run's bookkeeping. RUN_DB_NAME: behind
    # PgBouncer, the database alias with a server pool of its own (``freesdn_runs`` in
    # docker/pgbouncer/pgbouncer.ini); empty when the app connects to PostgreSQL
    # directly (the held connections are then the reservation).
    RUN_DB_NAME: str = ""
    RUN_DB_RESERVED: int = 2
    RUN_DB_MAX_OVERFLOW: int = 20
    # RESULT_DB_NAME: behind PgBouncer, the alias each finished action's result is
    # kept through (``freesdn_results``): a server pool of its own, which run
    # transactions waiting on a locked row cannot all hold (G03-6). Empty: the run
    # path's own database (RUN_DB_NAME, or DATABASE_URL's).
    RESULT_DB_NAME: str = ""

    @property
    def run_database_url(self) -> str:
        """DATABASE_URL, on the RUN_DB_NAME database alias when one is set."""
        url = str(self.DATABASE_URL)
        if not self.RUN_DB_NAME:
            return url
        from sqlalchemy.engine import make_url

        return make_url(url).set(database=self.RUN_DB_NAME).render_as_string(hide_password=False)

    @property
    def result_database_url(self) -> str:
        """DATABASE_URL on the RESULT_DB_NAME alias when one is set, else the run
        path's (``run_database_url``)."""
        if not self.RESULT_DB_NAME:
            return self.run_database_url
        from sqlalchemy.engine import make_url

        url = make_url(str(self.DATABASE_URL)).set(database=self.RESULT_DB_NAME)
        return url.render_as_string(hide_password=False)

    # ===========================================
    # LogDB (TimescaleDB) Settings
    # ===========================================
    LOGDB_URL: str | None = None  # Set via env: LOGDB_URL=postgresql+asyncpg://...
    LOGDB_POOL_SIZE: int = 10
    LOGDB_MAX_OVERFLOW: int = 15

    @field_validator("ENVIRONMENT", mode="before")
    @classmethod
    def _normalize_environment(cls, v: object) -> str:
        """Normalize + allowlist ENVIRONMENT so a deploy typo can't fail OPEN.

        Every production guard matches the EXACT lowercase strings
        ``"production"``/``"staging"`` (e.g. is_production, the insecure-default
        SECRET_KEY/POSTGRES_PASSWORD checks, Secure-cookie selection, Swagger
        gating). A value like ``"Production"``, ``"PROD"`` or ``"prod"``
        previously slipped past every one of them — the operator believed they
        were running hardened while actually running with development fail-open.
        Lowercasing fixes case typos; the allowlist rejects abbreviations by
        refusing to start (fail-closed) rather than silently degrading.
        """
        if v is None:
            return "development"
        normalized = str(v).strip().lower()
        allowed = {"development", "staging", "production"}
        if normalized not in allowed:
            raise ValueError(
                f"Invalid ENVIRONMENT {v!r} (normalized {normalized!r}): must be "
                f"one of {sorted(allowed)}. Refusing to start to avoid silently "
                f"running with development fail-open security in a deployment "
                f"that intended production hardening."
            )
        return normalized

    @model_validator(mode="after")
    def check_logdb_url(self) -> "Settings":
        """Require LOGDB_URL in production/staging; warn in development."""
        import warnings

        if not self.LOGDB_URL:
            if self.ENVIRONMENT in ("production", "staging"):
                raise ValueError(
                    "CRITICAL: LOGDB_URL is required. The LogDB (TimescaleDB) "
                    "database is mandatory for time-series data (metrics, health "
                    "checks, heartbeats, events). Set LOGDB_URL via environment "
                    "variable before deploying to production or staging."
                )
            warnings.warn(
                "LOGDB_URL not set — time-series features will be unavailable. "
                "Set LOGDB_URL for full functionality.",
                stacklevel=2,
            )
        return self

    @model_validator(mode="after")
    def check_debug_is_development_only(self) -> "Settings":
        """Refuse ``DEBUG`` in production and staging.

        ``DEBUG`` echoes every SQL statement with its parameters into the log (password
        hashes, sealed device credentials, tokens); it once also returned a password
        reset link to whoever asked (gate S1). Nothing ties it to development
        otherwise, so a deployment that sets it by mistake refuses to start.
        """
        if self.DEBUG and self.ENVIRONMENT in ("production", "staging"):
            raise ValueError(
                f"DEBUG=true is for development only and ENVIRONMENT is "
                f"{self.ENVIRONMENT!r}: remove DEBUG (or set it to false) and start again."
            )
        return self

    @model_validator(mode="after")
    def build_database_url(self) -> "Settings":
        """Build database URL from components if not provided."""
        if self.DATABASE_URL is None:
            self.DATABASE_URL = PostgresDsn.build(
                scheme="postgresql+asyncpg",
                username=self.POSTGRES_USER,
                password=self.POSTGRES_PASSWORD,
                host=self.POSTGRES_HOST,
                port=self.POSTGRES_PORT,
                path=self.POSTGRES_DB,
            )
        return self

    @model_validator(mode="after")
    def check_secret_key(self) -> "Settings":
        """Block insecure SECRET_KEY in production/staging; auto-generate for dev."""
        import warnings

        _INSECURE_DEFAULTS = {
            "CHANGE-ME-IN-PRODUCTION-USE-STRONG-KEY",
            "CHANGE_ME_generate_a_64_char_random_string",
            "__CHANGE_ME__",  # the literal placeholder shipped in the tier .env.*.example files
            "changeme",
            "secret",
        }
        if not self.SECRET_KEY or self.SECRET_KEY in _INSECURE_DEFAULTS:
            if self.ENVIRONMENT in ("production", "staging"):
                raise ValueError(
                    "CRITICAL: SECRET_KEY is set to a default/insecure value. "
                    "Set a strong random SECRET_KEY via environment variable before "
                    "deploying to production or staging."
                )
            # Auto-generate for development
            import secrets

            self.SECRET_KEY = secrets.token_urlsafe(32)
            warnings.warn(
                "Auto-generated ephemeral SECRET_KEY for development. "
                "Set FREESDN_SECRET_KEY for persistence.",
                stacklevel=2,
            )
        if len(self.SECRET_KEY) < 32:
            if self.ENVIRONMENT in ("production", "staging"):
                raise ValueError(
                    "SECRET_KEY must be at least 32 characters for production/staging."
                )
            warnings.warn(
                "SECRET_KEY is shorter than 32 characters — use a longer key.",
                stacklevel=2,
            )
        return self

    @field_validator("JWT_SIGNING_KEY")
    @classmethod
    def check_jwt_signing_key(cls, value: str) -> str:
        """An explicitly supplied signing key must not silently weaken auth."""
        if value and (
            len(value) < 32
            or any(char.isspace() for char in value)
            or "change_me" in value.lower()
            or "change-me" in value.lower()
        ):
            raise ValueError(
                "JWT_SIGNING_KEY must be empty for legacy compatibility or a "
                "random key of at least 32 characters, without whitespace/placeholders."
            )
        return value

    @property
    def jwt_signing_key(self) -> str:
        """One active JWT key; credential encryption keeps using SECRET_KEY."""
        return self.JWT_SIGNING_KEY or self.SECRET_KEY

    @model_validator(mode="after")
    def check_encryption_salt(self) -> "Settings":
        """Block insecure ENCRYPTION_SALT in production/staging; auto-generate for dev."""
        import warnings

        _INSECURE_SALTS = {
            "freesdn-credential-salt-v1",
            "CHANGE_ME_generate_a_unique_salt",
            "__CHANGE_ME__",  # the literal placeholder shipped in the tier .env.*.example files
        }
        if not self.ENCRYPTION_SALT or self.ENCRYPTION_SALT in _INSECURE_SALTS:
            if self.ENVIRONMENT in ("production", "staging"):
                raise ValueError(
                    "CRITICAL: ENCRYPTION_SALT must be changed from the default "
                    "before deploying to production or staging."
                )
            # Auto-generate for development
            import secrets

            self.ENCRYPTION_SALT = secrets.token_urlsafe(16)
            warnings.warn(
                "Auto-generated ephemeral ENCRYPTION_SALT for development. "
                "Set FREESDN_ENCRYPTION_SALT for persistence.",
                stacklevel=2,
            )
        return self

    @model_validator(mode="after")
    def check_postgres_password(self) -> "Settings":
        """Block insecure POSTGRES_PASSWORD in production/staging; auto-generate for dev."""
        import warnings

        _INSECURE_PASSWORDS = {
            "freesdn_dev",
            "postgres",
            "password",
            "changeme",
            "CHANGE_ME_postgres_strong_password",
            "__CHANGE_ME__",  # the literal placeholder shipped in the tier .env.*.example files
        }
        if not self.POSTGRES_PASSWORD or self.POSTGRES_PASSWORD in _INSECURE_PASSWORDS:
            if self.ENVIRONMENT in ("production", "staging"):
                raise ValueError(
                    "CRITICAL: POSTGRES_PASSWORD is set to a default/insecure value. "
                    "Set a strong POSTGRES_PASSWORD via environment variable before "
                    "deploying to production or staging."
                )
            # Auto-generate for development
            if not self.POSTGRES_PASSWORD:
                import secrets

                self.POSTGRES_PASSWORD = secrets.token_urlsafe(16)
                warnings.warn(
                    "Auto-generated ephemeral POSTGRES_PASSWORD for development. "
                    "Set FREESDN_POSTGRES_PASSWORD for persistence.",
                    stacklevel=2,
                )
            else:
                warnings.warn(
                    "POSTGRES_PASSWORD is using an insecure default. "
                    "Set a strong POSTGRES_PASSWORD before deploying.",
                    stacklevel=2,
                )
        elif self.ENVIRONMENT in ("production", "staging") and len(self.POSTGRES_PASSWORD) < 12:
            raise ValueError(
                "POSTGRES_PASSWORD must be at least 12 characters for production/staging. "
                "The installer generates a 32-character password; set a strong value."
            )
        return self

    @model_validator(mode="after")
    def check_cors_origins(self) -> "Settings":
        """Validate CORS_ORIGINS — reject wildcards, paths, cleartext in prod.

        Rules:
          - no ``*`` wildcard
          - no ``null`` origin
          - each origin must be a full absolute URL (scheme + netloc)
          - no path, query, or fragment components
          - in production/staging, ``http://`` is only allowed for
            localhost/127.0.0.1/::1, and those hosts are then stripped
            entirely from the final list (existing behavior)
        """
        import logging as _logging
        from urllib.parse import urlparse

        is_production = self.ENVIRONMENT in ("production", "staging")

        cleaned: list[str] = []
        removed_localhost: list[str] = []

        for origin in self.CORS_ORIGINS:
            # Reject wildcards (Starlette would error later — fail early)
            if origin == "*":
                raise ValueError("CORS_ORIGINS must not contain '*' wildcard")

            # Reject null origin (rare, dangerous)
            if origin.lower() == "null":
                raise ValueError("CORS_ORIGINS must not contain 'null'")

            try:
                parsed = urlparse(origin)
            except Exception as exc:
                raise ValueError(f"invalid CORS origin URL: {origin}") from exc

            # Must have scheme + netloc
            if not parsed.scheme or not parsed.netloc:
                raise ValueError(f"CORS origin must be absolute URL: {origin}")

            # Only http/https are valid CORS schemes
            if parsed.scheme not in ("http", "https"):
                raise ValueError(f"CORS origin must use http or https scheme: {origin}")

            # Must not have path or query (CORS origins are scheme+host+port only)
            if parsed.path not in ("", "/"):
                raise ValueError(f"CORS origin must not contain path: {origin}")
            if parsed.query or parsed.fragment:
                raise ValueError(f"CORS origin must not contain query/fragment: {origin}")

            host = (parsed.hostname or "").lower()

            if is_production:
                # In production, only https:// is allowed (except for
                # local loopback which is stripped below anyway).
                if parsed.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
                    raise ValueError(
                        f"CORS origin must use https:// in {self.ENVIRONMENT}: {origin}"
                    )
                # Strip localhost entirely in production (existing behavior)
                if host in {"localhost", "127.0.0.1", "::1"}:
                    removed_localhost.append(origin)
                    continue

            cleaned.append(origin)

        if is_production and removed_localhost:
            _logging.getLogger(__name__).warning(
                "SECURITY: Removed localhost CORS origins in %s: %s. "
                "Set FREESDN_CORS_ORIGINS to your production domain.",
                self.ENVIRONMENT,
                removed_localhost,
            )

        self.CORS_ORIGINS = cleaned

        if is_production and not self.CORS_ORIGINS:
            # INFO, not ERROR. This is the CORRECT state for the shipped
            # topology: install.sh brings up the bundled Caddy edge, which
            # serves the SPA and proxies /api on ONE origin, so no cross-origin
            # grant is needed and refusing them all is the hardened posture we
            # want. Logging it as a SECURITY error meant every healthy default
            # install reported an error at boot -- alarming to a first-time
            # operator and noise in any log-based alerting.
            #
            # It was written when the frontend was served separately (8df73c22,
            # the cookie-auth work), where the grant really was required. The
            # deployment changed and this line did not. Anyone who does split
            # the UI onto another domain finds out immediately and visibly --
            # their browser blocks the calls -- so this line is not their only
            # signal, and it is not worth an error on everyone else's install.
            _logging.getLogger(__name__).info(
                "No CORS origins configured for %s: cross-origin browser "
                "requests will be refused. Expected for a single-origin "
                "deployment behind the bundled edge. If you serve the UI from a "
                "different domain, set FREESDN_CORS_ORIGINS to it.",
                self.ENVIRONMENT,
            )

        return self

    # ===========================================
    # Redis Settings
    # ===========================================
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: str | None = None
    REDIS_DB: int = 0
    # ── Redis/Valkey high availability (Sentinel) ──────────────────────────────
    # When REDIS_SENTINELS is set (comma-separated host:port list, e.g.
    # "redis-sentinel-1:26379,redis-sentinel-2:26379,redis-sentinel-3:26379"),
    # every client created via app.core.redis_client resolves the current master
    # through Sentinel and therefore follows an automatic failover. Empty = a
    # single-node direct connection to REDIS_HOST (dev / lite / pro). The server
    # may be Redis or Valkey — both speak RESP and ship the same Sentinel.
    REDIS_SENTINELS: str = ""
    REDIS_MASTER_NAME: str = "freesdn-master"

    # go2rtc restream sidecar (live MSE/WebRTC). The backend registers streams
    # via this API and proxies MSE to the browser; go2rtc is not exposed publicly.
    GO2RTC_URL: str = "http://go2rtc:1984"
    # go2rtc's own RTSP server on the same host: FFmpeg and ffprobe read a camera
    # there, so the camera's login is never on their command line.
    GO2RTC_RTSP_PORT: int = 8554

    # ===========================================
    # WebPush (browser push notifications for camera alerts)
    # ===========================================
    # VAPID keypair (ECDSA P-256, base64url). Generate once per deployment:
    #   python -c "from py_vapid import Vapid01; v=Vapid01(); v.generate_keys(); \
    #     import base64; \
    #     print('priv', base64.urlsafe_b64encode(v.private_key.private_numbers().private_value.to_bytes(32,'big')).decode().rstrip('=')); \
    #     print('pub',  base64.urlsafe_b64encode(v.public_key.public_bytes(... )).decode())"
    # (or `vapid --gen` from the py-vapid CLI). Leave blank to disable push.
    VAPID_PUBLIC_KEY: str = ""
    VAPID_PRIVATE_KEY: str = ""
    # ``mailto:`` (or https) contact, sent in the VAPID JWT `sub` claim.
    VAPID_SUBJECT: str = "mailto:admin@freesdn.local"

    # Camera event (alert) retention — the cameras.camera_events table grows as
    # NVRs stream alerts; a daily task prunes rows older than this.
    CAMERA_EVENT_RETENTION_DAYS: int = 90

    # Platform event history (events.event_records in the LogDB) and webhook
    # delivery records (core.webhook_deliveries and core.webhook_dead_letters):
    # a daily task deletes rows older than this many days (1-36500). Project
    # decision 2026-11-13: 30 days. The LogDB also has its own Timescale drop
    # policy on event_records (180 days, scripts/migrate_logdb.py), so on an
    # install where that policy exists a value above 180 keeps events for 180.
    EVENT_RETENTION_DAYS: int = 30

    # Reports, notifications, runs and resolved alerts: a daily task deletes what is older
    # than this many days (1-36500). Project decision 2026-12-26: one year. Never incidents,
    # the audit log or evidence. See app/services/history_retention.py.
    HISTORY_RETENTION_DAYS: int = 365

    # Evidence archive (legal hold): durable on-disk store for exported clips kept
    # off the NVR with a SHA-256 integrity hash. Mount a persistent volume here.
    EVIDENCE_DIR: str = "/data/evidence"

    # Fabric durable-artifact store: when a Fabric write Connection stages a blob
    # (e.g. a camera snapshot bound for a TrueNAS dataset), the bytes are copied
    # here so they survive the transient ArtifactBroker TTL until an operator
    # signs off the staged change (which can be hours/days later). Mount a
    # PERSISTENT volume here in production — the default is ephemeral on a fresh
    # container and a restart would lose pending blobs.
    FABRIC_ARTIFACT_DURABLE_DIR: str = "/data/fabric_artifacts"

    # Fabric webhook trusted destinations — comma-separated hostnames / IPs that
    # the ``fabric.webhook`` operation may reach EVEN IF they are private / LAN /
    # tailnet (e.g. a self-hosted n8n, Home Assistant, Node-RED, Zapier-relay).
    # Deploy-owner controlled (NOT per-org/operator input). These are still
    # DNS-pinned + TLS-verified by the SSRF guard; cloud-metadata is NEVER
    # reachable. Empty (default) = only public destinations are allowed.
    # Example: "n8n.example.net,10.0.0.50"
    FABRIC_WEBHOOK_ALLOWED_HOSTS: str = ""

    # Plugin outbound-HTTP trusted destinations. Exactly the same contract as
    # FABRIC_WEBHOOK_ALLOWED_HOSTS above, for exactly the same reason, applied
    # to ``ctx.http`` in the plugin SDK.
    #
    # Without this a plugin could only ever reach the PUBLIC internet, which is
    # close to useless for a self-hosted infrastructure controller: NetBox,
    # Gotify, Grafana, Home Assistant and Uptime Kuma all live on the
    # operator's own network -- netbox-sync can reach the public NetBox demo and
    # not the NetBox in the next rack.
    #
    # Deploy-owner controlled and NOT reachable from per-org or operator input,
    # so a plugin cannot widen its own reach. Entries are still DNS-pinned and
    # TLS-verified by the SSRF guard, and cloud-metadata endpoints are never
    # reachable regardless. Empty (default) = public destinations only.
    # Example: "netbox.lan,10.0.0.50,gotify.internal"
    PLUGIN_HTTP_ALLOWED_HOSTS: str = ""

    # Notification destinations the deploy owner trusts. Same contract again,
    # applied to outbound notification providers -- the generic webhook, and the
    # push services (Discord / ntfy / Gotify).
    #
    # This one is load-bearing rather than convenient. Every notification
    # provider posts through the SSRF guard with no allowlist, so a webhook to
    # anything on the operator's own network is refused. That was tolerable
    # while the webhook targets were Slack and Teams, which are public. It stops
    # being tolerable for ntfy and Gotify: both are self-hosted by default, and
    # a self-hosted push server that FreeSDN cannot reach is not a notification
    # channel at all.
    #
    # Deploy-owner controlled, not reachable from per-org or operator input.
    # Entries are still DNS-pinned and TLS-verified, and cloud-metadata
    # endpoints stay unreachable regardless of what is listed here.
    # Example: "gotify.internal,ntfy.lan,10.0.0.50"
    NOTIFICATION_ALLOWED_HOSTS: str = ""

    # Webhook targets the deploy owner trusts on a private network. Same
    # contract again, applied to the Webhooks / Integrations delivery engine
    # (event deliveries, retries, test sends). The usual receiver of a FreeSDN
    # webhook is an n8n, Node-RED or Home Assistant on the same LAN or tailnet,
    # which the SSRF guard refuses unless it is listed here.
    #
    # Deploy-owner controlled, not reachable from per-org or operator input.
    # Entries are still DNS-pinned and TLS-verified, and loopback, link-local and
    # cloud-metadata addresses stay unreachable regardless of what is listed.
    # Example: "n8n.lan,10.0.0.50"
    WEBHOOK_ALLOWED_HOSTS: str = ""

    # Optional shared secret for signing outbound ``fabric.webhook`` bodies. When
    # set, every fabric.webhook POST carries ``X-Fabric-Signature: sha256=<hmac>``
    # over the exact request body, so the receiver (n8n/Zapier/…) can verify the
    # callback genuinely came from FreeSDN and wasn't spoofed by anyone who knows
    # the webhook URL. Empty = unsigned. Rotate via the env, not in code.
    FABRIC_WEBHOOK_SIGNING_SECRET: str = ""

    # Computed Redis URL
    REDIS_URL: RedisDsn | None = None

    @model_validator(mode="after")
    def build_redis_url(self) -> "Settings":
        """Build Redis URL from components if not provided."""
        if self.ENVIRONMENT in ("production", "staging"):
            if not self.REDIS_PASSWORD:
                raise ValueError(
                    f"SECURITY: Redis password is required in {self.ENVIRONMENT}. "
                    "Set FREESDN_REDIS_PASSWORD."
                )
            if self.REDIS_PASSWORD == "__CHANGE_ME__" or len(self.REDIS_PASSWORD) < 12:
                raise ValueError(
                    f"SECURITY: REDIS_PASSWORD is a placeholder or too short in {self.ENVIRONMENT}. "
                    "Use the installer-generated value or set a strong (12+ char) password."
                )
        if self.REDIS_URL is None:
            self.REDIS_URL = RedisDsn.build(
                scheme="redis",
                password=self.REDIS_PASSWORD,
                host=self.REDIS_HOST,
                port=self.REDIS_PORT,
                path=str(self.REDIS_DB),
            )
        return self

    # ===========================================
    # Celery Settings
    # ===========================================
    CELERY_BROKER_URL: str | None = None
    CELERY_RESULT_BACKEND: str | None = None

    @model_validator(mode="after")
    def build_celery_urls(self) -> "Settings":
        """Build Celery URLs from Redis URL."""
        redis_url = str(self.REDIS_URL)
        if self.CELERY_BROKER_URL is None:
            self.CELERY_BROKER_URL = redis_url
        if self.CELERY_RESULT_BACKEND is None:
            self.CELERY_RESULT_BACKEND = redis_url
        return self

    @model_validator(mode="after")
    def warn_unauthenticated_metrics(self) -> "Settings":
        """Warn when /metrics is enabled without a token in production/staging.

        The Prometheus endpoint leaks the route inventory, in-progress-request
        gauges, and auth-failure counters to anyone who can reach the API port.
        the real fail-closed lives in ``setup_metrics`` (metrics.py),
        which only exposes the UNAUTHENTICATED ``/metrics`` endpoint in
        development — in production/staging without a token it is simply not
        served (no telemetry leak). We do NOT raise here, because /metrics is
        internal-only in the shipped compose (the API publishes no host port) and
        crashing boot would be disproportionate; an operator who wants prod
        scraping must set METRICS_AUTH_TOKEN (and point Prometheus at a
        matching bearer_token_file). This warning nudges them. Mirrors the CORS
        nudge above.
        """
        if (
            self.ENVIRONMENT in ("production", "staging")
            and self.ENABLE_METRICS
            and not self.METRICS_AUTH_TOKEN
        ):
            import logging as _logging

            _logging.getLogger(__name__).warning(
                "SECURITY: /metrics is enabled but no METRICS_AUTH_TOKEN "
                "is set in %s — the unauthenticated endpoint will NOT be served "
                "(fail-closed). Set METRICS_AUTH_TOKEN to enable "
                "authenticated Prometheus scraping.",
                self.ENVIRONMENT,
            )
        return self

    # ===========================================
    # Feature Flags
    # ===========================================
    # Read-only / staging mode for Omada (and other adapters that use this gate).
    # When True, every write operation against an external controller is staged
    # to the local DB (adapter_pending_changes) and the controller is NOT touched.
    # Operators can review staged changes and explicitly opt in to push them in
    # a non-prod environment. Default safe-by-default for production deploys.
    OMADA_READ_ONLY: bool = True
    # Same gate, generalised — when True, writes to ANY managed controller
    # (Omada / OPNsense / Hikvision / etc.) go through staging instead of
    # touching the live device. OMADA_READ_ONLY is kept as an alias for clarity.
    ADAPTER_READ_ONLY: bool = True

    # ── Gentle polling of production gear ────────────────────────────────────
    # Floor for the periodic FULL gateway sync (rules, NAT, VPN, interfaces,
    # leases: a dozen API calls). A gateway's own sync_interval_seconds is
    # respected above this floor. 30 min by default: the 2-minute health poll
    # already covers reachability and WAN state, and a 5-minute full sync helped
    # exhaust an OPNsense PHP pool on the 2026-11 soak. Lower it (>= 300) only
    # for a box that can take it.
    GATEWAY_SYNC_MIN_INTERVAL_SECONDS: int = Field(default=1800, ge=300, le=86400)
    # How often the full sync may download the whole config.xml to read legacy
    # (non-MVC) firewall rules. Between downloads the last imported rules stand.
    GATEWAY_CONFIG_XML_REFRESH_SECONDS: int = Field(default=21600, ge=1800, le=604800)

    # ── Polling budgets (project decision 2026-11-13) ──────────────────────────
    # How often each scheduled poller contacts a device. Every one of them also
    # takes the device's slot (app/core/device_slot.py), so two pollers never
    # talk to one box at once, and skips a device whose shared breaker is open.
    # Light firewall health (connect + gateway status + IDS): 2-5 min.
    FIREWALL_HEALTH_INTERVAL_SECONDS: int = Field(default=300, ge=120, le=900)
    # Controllers (Omada, UniFi, Proxmox-as-controller, ...): discovery plus the
    # deep sync no more often than this, whatever a controller's own interval.
    CONTROLLER_SYNC_MIN_INTERVAL_SECONDS: int = Field(default=600, ge=300, le=86400)
    # Per-device status read through each controller (was every minute).
    DEVICE_STATUS_INTERVAL_SECONDS: int = Field(default=300, ge=60, le=3600)
    # Controller reachability. Omada keeps its session between probes and asks
    # loginStatus; types that authenticate every request (OPNsense, pfSense,
    # MikroTik, Hikvision, Proxmox with an API token) open no session. Those are
    # probed every run.
    CONTROLLER_HEALTH_INTERVAL_SECONDS: int = Field(default=120, ge=60, le=900)
    # Types whose probe is a login (UniFi, OpenWrt, Omada cloud, Proxmox with a
    # password, TrueNAS, FreePBX, ONVIF) are probed at most this often.
    CONTROLLER_LOGIN_PROBE_INTERVAL_SECONDS: int = Field(default=300, ge=60, le=3600)
    # Omada controller alert monitor.
    OMADA_MONITOR_INTERVAL_SECONDS: int = Field(default=300, ge=120, le=900)
    # NVRs and phones: 5 min.
    CAMERA_HEALTH_INTERVAL_SECONDS: int = Field(default=300, ge=60, le=3600)
    VOIP_HEALTH_INTERVAL_SECONDS: int = Field(default=300, ge=120, le=3600)
    # NVR alert ingest reads the recorder's CURRENTLY buffered events, so a long
    # interval loses events between polls. It takes the NVR's slot like every
    # other poller and skips while the NVR's breaker is open.
    CAMERA_ALERT_POLL_INTERVAL_SECONDS: int = Field(default=30, ge=15, le=900)
    # Proxmox and TrueNAS (and other storage) monitors: 2-5 min.
    HYPERVISOR_HEALTH_INTERVAL_SECONDS: int = Field(default=120, ge=60, le=900)
    STORAGE_HEALTH_INTERVAL_SECONDS: int = Field(default=120, ge=60, le=900)
    # Device configuration backups (OPNsense config.xml, OpenWrt sysupgrade):
    # the interval given to newly discovered backup targets, in hours.
    CONFIG_BACKUP_INTERVAL_HOURS: int = Field(default=24, ge=6, le=168)
    # Desired-vs-pushed config reconciliation. Database only (no device I/O).
    RECONCILE_INTERVAL_SECONDS: int = Field(default=900, ge=300, le=86400)

    # ── Interactive (UI) reads of a device ───────────────────────────────────
    # How long a page's live read waits for the device's slot before it serves
    # the last data read from the device, with its "as of" time.
    DEVICE_UI_READ_WAIT_SECONDS: float = Field(default=2.0, ge=0.0, le=30.0)
    # With nothing cached yet, how long in total it may wait before answering
    # 503 "device busy" (with Retry-After) instead of piling on.
    DEVICE_UI_READ_MAX_WAIT_SECONDS: float = Field(default=15.0, ge=0.0, le=120.0)
    # UI reads one device may run at once (background pollers are exclusive).
    DEVICE_UI_READ_CONCURRENCY: int = Field(default=2, ge=1, le=8)
    # How long the last live answer is kept to serve while the device is busy.
    DEVICE_UI_READ_CACHE_SECONDS: int = Field(default=86400, ge=60, le=604800)
    # How long a write waits for the device's slot (a poll or another write in
    # progress) before it is refused with "device busy"; nothing is sent then.
    DEVICE_WRITE_SLOT_WAIT_SECONDS: float = Field(default=5.0, ge=0.0, le=60.0)

    # ── Celery queue heartbeats ──────────────────────────────────────────────
    # A queue whose heartbeat task has not run for this long is reported
    # stalled in /health/detail and freesdn_celery_queue_stalled.
    CELERY_QUEUE_STALE_SECONDS: int = Field(default=180, ge=60, le=3600)

    # ── VPN / connectivity mode ────────────────────────────────────────────────
    # FreeSDN is a controller, not a firewall OS — it is CAPLESS by default.
    #   off       - no VPN (default; no privileged container, matches Omada/UniFi)
    #   sidecar   - privileged vpn sidecar (docker-compose.vpn.yml + COMPOSE_PROFILES=vpn)
    #   userspace - unprivileged userspace overlay (roadmap)
    # Legacy env flags are reconciled onto this by `resolved_vpn_mode` so existing
    # deployments keep working. See docs.freesdn.org.
    VPN_MODE: str = "off"

    # Credential key-canary override. At startup the app verifies SECRET_KEY can
    # still decrypt EXISTING stored credentials; on a mismatch (wrong SECRET_KEY
    # / wrong env file) it refuses to boot in production so it never silently
    # re-encrypts new secrets under a key that can't read the old ones. Set True
    # ONLY for an intentional key rotation after the creds have been re-encrypted.
    ALLOW_CREDENTIAL_KEY_MISMATCH: bool = False

    # Backups contain decrypted secrets (controller/device credentials, config).
    # They are encrypted at rest by default (is_encrypted defaults True). In
    # production/staging a caller/policy asking for a PLAINTEXT backup is upgraded
    # to encrypted (fail-closed) unless an operator explicitly opts into the risk
    # here — e.g. for portability to a host without this SECRET_KEY.
    BACKUP_ALLOW_PLAINTEXT: bool = False

    # A local/NFS backup storage location must resolve inside /data/backups
    # (the backup_data volume) or inside one of these extra roots:
    # comma-separated absolute paths, e.g. "/mnt/nas-backups,/srv/backups".
    # Server configuration ONLY (environment / .env); the web UI and API cannot
    # widen it. Mount each extra root into api, worker and worker-io.
    BACKUP_LOCAL_EXTRA_ROOTS: str = ""

    # Disk-backed shared transfer pool, independent of an archive's NFS/provider
    # root. All API processes using this path must use the same policy. /tmp in
    # shipped containers is tmpfs and is deliberately refused by the pool.
    BACKUP_DOWNLOAD_SPOOL: str = "/data/backups/.transfers"
    BACKUP_DOWNLOAD_SLOTS: int = Field(default=4, ge=1, le=16)
    BACKUP_DOWNLOAD_FREE_BYTES: int = Field(default=1024 * 1024 * 1024, ge=0)
    BACKUP_DOWNLOAD_SECONDS: int = Field(default=900, ge=1, le=86400)

    # Trusted deployment callback for vault OIDC confirmation only. Empty
    # leaves OIDC confirmation unavailable; local/LDAP confirmation still use
    # their existing factors. Application construction validates an explicit
    # HTTPS URL and never derives it from request Host, Origin or login input.
    VAULT_OIDC_REDIRECT_URI: str = Field(default="", max_length=2048)

    # Ollama is a "local LLM by design", so its provider base_url historically
    # accepted any host — which let an org_admin point it at internal services
    # (Redis/Postgres/other tenants) as a blind SSRF pivot. We now block
    # private/loopback/link-local base_url hosts (resolving hostnames too) UNLESS
    # an operator who genuinely runs a local/LAN Ollama opts in here.
    AI_OLLAMA_ALLOW_PRIVATE_HOSTS: bool = False

    # Extra hostnames an operator may point an AI provider base_url at, CSV.
    #
    # This was read with ``getattr(settings, "AI_PROVIDER_PROXY_HOSTS", None)``
    # but never DECLARED, and ``model_config`` sets ``extra="ignore"`` -- so
    # setting the variable did nothing at all, getattr always returned None, and
    # the escape hatch was inert. The 400 body at modules/ai/api.py:199 tells the
    # operator to set exactly this variable, and both the AI-assistant docs page
    # and the configuration reference document it, so the fix is to make the
    # variable real rather than to correct three places to say it does not work.
    AI_PROVIDER_PROXY_HOSTS: str = ""

    # Two more knobs the code reaches for with getattr() but never declared, so
    # extra="ignore" discarded them and the operator's value never applied.
    # Neither is documented, and both have working fallbacks, so nothing was
    # broken -- but each was unsettable, which is not what the call site intends.
    #
    # FRONTEND_URL builds the password-reset link; empty keeps the existing
    # fallback to CORS_ORIGINS[0] then http://localhost:3000.
    FRONTEND_URL: str = ""
    # An independently managed deployment identifier, not a secret or vault key.
    # Empty disables report-mail approval. Rotate BEFORE starting restored workers.
    SLA_REPORT_DELIVERY_EPOCH: str = ""

    @field_validator("SLA_REPORT_DELIVERY_EPOCH")
    @classmethod
    def validate_report_delivery_epoch(cls, value: str) -> str:
        if not value:
            return ""
        try:
            epoch = UUID(value)
            if epoch.version != 4:
                raise ValueError
        except ValueError:
            raise ValueError("SLA_REPORT_DELIVERY_EPOCH must be empty or a UUID4") from None
        return str(epoch)

    # UniFi refuses RFC1918 controller hosts when this is false. It defaulted to
    # True at the call site, so the guard could never be switched ON.
    ALLOW_PRIVATE_CONTROLLER_HOSTS: bool = True

    # Sandbox directory the Proxmox storage-upload applier may read from.
    # Stops a malicious staging payload from setting ``file_path`` to
    # ``/etc/passwd`` or ``/app/.env`` and exfiltrating arbitrary host
    # files via the Proxmox upload API.
    PROXMOX_UPLOAD_DIR: str = "/var/lib/freesdn/uploads"

    ENABLE_METRICS: bool = True
    ENABLE_DOCS: bool = True  # Swagger/ReDoc
    # Structural soft-delete defence (Pattern 1). When True, a global
    # do_orm_execute listener injects ``deleted_at IS NULL`` into every ORM
    # SELECT / Session.get() / relationship load against a SoftDeleteMixin
    # model, retiring the whole soft-delete-leak class at once. Opt out per
    # query with ``.execution_options(include_deleted=True)``. Defaults OFF:
    # it is a broad behavioural change that must be validated against a real
    # Postgres in staging before enabling. Bulk UPDATE/DELETE and ON CONFLICT
    # bypass the listener and must keep their explicit deleted_at filters.
    ENABLE_SOFT_DELETE_GLOBAL_FILTER: bool = False
    # when set, /metrics requires Authorization: Bearer <token>.
    # Leave empty for local/dev (metrics exposed without auth - leaks labels).
    # Generate with: openssl rand -hex 32
    METRICS_AUTH_TOKEN: str | None = None
    # High-trust plugin distribution defaults. Direct URL installs and
    # runtime dependency installation stay opt-in even for admins.
    PLUGIN_ENABLE_DIRECT_URL_INSTALLS: bool = False
    # ZIP uploads (install and upgrade): on by default, the standard path for private
    # plugins. An uploaded plugin carries no publisher signature, so each install
    # answers with a warning; false leaves only the signed marketplace (decided
    # 2026-12-17 night).
    PLUGIN_ENABLE_UPLOADS: bool = True
    PLUGIN_ALLOW_RUNTIME_PYTHON_DEPS: bool = False

    # ===========================================
    # Startup Behavior
    # ===========================================
    # If True, the application will refuse to start when critical subsystems
    # (event_bus, modules) fail during startup.  Non-critical subsystems
    # (automation, plugins, device_sync, dpi_rules) always degrade gracefully.
    STRICT_STARTUP: bool = False

    # Readiness probe (/health/ready) gating. By default only the per-instance
    # primary DB + critical subsystems hard-gate readiness; Redis/LogDB are
    # probed and REPORTED but do NOT 503, because hard-gating readiness on a
    # SHARED dependency makes a transient Redis blip (or the Sentinel failover
    # window) pull every instance at once → a cascading outage. Set True only if
    # you want strict readiness that also 503s when Redis/LogDB are unreachable.
    READINESS_STRICT_DEPS: bool = False

    # ===========================================
    # Logging
    # ===========================================
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"  # json or text

    # ===========================================
    # Rate Limiting
    # ===========================================
    # False lifts the request limit below and the one of the public agent downloads.
    # Under /auth/ both the request limit and the stricter sign-in limits stay on, and the
    # request limit on /oauth2/, /agents/auth/ and /setup/, which take credentials too.
    RATE_LIMIT_ENABLED: bool = True
    # Global per-principal request limit enforced by RateLimitMiddleware.
    # Keyed by authenticated user (signature-verified JWT ``sub``) when a
    # valid access cookie is present, falling back to client IP otherwise.
    # Defaults are intentionally generous so a busy SPA (many parallel
    # XHRs) and several users behind one NAT don't hit 429s. Tune down in
    # production via env if a single principal should be throttled harder.
    # The stricter sign-in limits (api/v1/endpoints/auth.py) are fixed in the code.
    RATE_LIMIT_RPM: int = 600
    RATE_LIMIT_BURST: int = 120

    # ===========================================
    # Audit Tamper-Evidence
    # ===========================================
    # HMAC key used to chain audit log rows. Each new audit row stores
    # ``HMAC-SHA256(AUDIT_HMAC_KEY, prev_hash || canonical_json)`` in
    # ``row_hmac`` so a later replay/UPDATE on a single row breaks the
    # chain and can be detected via ``GET /audit/validate``. This is
    # tamper-EVIDENCE, not tamper-PREVENTION — a DB admin can still
    # delete the table, but they cannot surgically edit a single row
    # without invalidating the HMAC.
    #
    # Leave unset to derive from SECRET_KEY at startup (deterministic
    # per-deployment without forcing operators to manage a second key).
    AUDIT_HMAC_KEY: str | None = None

    # ===========================================
    # Plugin Supply-Chain Hardening
    # ===========================================
    # When PLUGIN_ALLOW_RUNTIME_PYTHON_DEPS is on, uv installs for
    # plugin Python deps are run with ``--require-hashes`` and pinned to
    # this index URL. Plugins MUST ship a ``requirements.txt`` containing
    # ``--hash=sha256:...`` annotations or the install is refused.
    PLUGIN_PYPI_INDEX_URL: str = "https://pypi.org/simple/"

    @property
    def resolved_vpn_mode(self) -> str:
        """Single source of truth for the VPN mode.

        Prefers the explicit VPN_MODE setting; falls back to reconciling the
        legacy env flags (FREESDN_OPENVPN_SIDECAR / FREESDN_WIREGUARD_SIDECAR ->
        sidecar; FREESDN_VPN_AUTOSTART -> userspace) so pre-existing deployments
        keep their behavior. Returns one of: "off", "sidecar", "userspace".
        """
        mode = (self.VPN_MODE or "off").strip().lower()
        if mode in ("sidecar", "userspace"):
            return mode
        if mode not in ("off", ""):
            # unknown value -> fail safe to off
            return "off"
        truthy = ("1", "true", "yes", "on")
        if (
            os.environ.get("FREESDN_OPENVPN_SIDECAR", "").strip().lower() in truthy
            or os.environ.get("FREESDN_WIREGUARD_SIDECAR", "").strip().lower() in truthy
        ):
            return "sidecar"
        if os.environ.get("FREESDN_VPN_AUTOSTART", "").strip().lower() in truthy:
            return "userspace"
        return "off"


@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()


# Export settings instance
settings = get_settings()
