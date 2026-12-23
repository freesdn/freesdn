# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Private complete-account payload implementation, not release qualified.

Account/provider/grant collection uses one PostgreSQL statement. This is not a
snapshot of every core/module resource. Export authority and encryption of the
whole archive remain caller duties; portable field secrets must never be logged.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, NoReturn, cast
from uuid import UUID

from cryptography.fernet import InvalidToken
from sqlalchemy import Select, func, literal, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.functions import Function

from app.core.security_utils import decrypt_field, encrypt_field
from app.models.core import Site, User, UserRole, UserSiteAccess
from app.models.sso import SSOProtocol, SSOProvider, SSOProviderStatus

from .account_security_codec import (
    NO_PASSWORD_HASH,
    AccountSecurityFormatError,
    ActiveAccountWithoutPassword,
    require_backup_code_hashes,
    require_password_hash,
    require_portable_seed,
)
from .vault_settings import VAULT_LEFT_OUT, VaultSecrets

FORMAT = "2.0.0"
USER_FIELDS = (
    "id",
    "organization_id",
    "username",
    "email",
    "full_name",
    "language",
    "preferences",
    "hashed_password",
    "role",
    "is_active",
    "is_verified",
    "mfa_enabled",
    "mfa_secret",
    "mfa_backup_codes",
    "mfa_pending_secret",
    "mfa_pending_backup_codes",
    "mfa_last_totp_step",
    "token_version",
    "failed_login_attempts",
    "locked_until",
    "last_login",
    "auth_provider",
    "external_id",
    "sso_provider_id",
)
PROVIDER_FIELDS = (
    "id",
    "organization_id",
    "name",
    "slug",
    "description",
    "protocol",
    "status",
    "icon_url",
    "display_order",
    "oidc_issuer",
    "oidc_client_id",
    "oidc_client_secret",
    "oidc_scopes",
    "oidc_discovery_url",
    "saml_entity_id",
    "saml_sso_url",
    "saml_slo_url",
    "saml_certificate",
    "saml_signing_key",
    "saml_name_id_format",
    "ldap_url",
    "ldap_bind_dn",
    "ldap_bind_password",
    "ldap_base_dn",
    "ldap_user_search_filter",
    "ldap_group_search_filter",
    "ldap_use_tls",
    "ldap_tls_ca_cert",
    "attribute_mapping",
    "role_mapping",
    "jit_provisioning",
    "default_role",
    "extra_settings",
)
PROVIDER_SECRETS = ("oidc_client_secret", "saml_signing_key", "ldap_bind_password")
USER_SEEDS = ("mfa_secret", "mfa_pending_secret")
#: What belongs to each of these secrets. A second factor the source could not open leaves
#: all of it out, and an account that is still here keeps all of its own.
_WITH_SEED = {
    "mfa_secret": ("mfa_enabled", "mfa_backup_codes", "mfa_last_totp_step"),
    "mfa_pending_secret": ("mfa_pending_backup_codes",),
}
GRANT_FIELDS = ("id", "user_id", "site_id", "access_level")
#: A deleted site a grant still names: enough to restore it as deleted. Without its grant
#: a user who may use no site would come back as one who may use all of them.
DELETED_SITE_FIELDS = ("id", "organization_id", "name", "slug", "deleted_at")
SNAPSHOT_LISTS = ("users", "sso_providers", "user_site_access")
ROLES = frozenset(role.value for role in UserRole)
#: Roles a site grant never limits (``CurrentUser.is_org_admin``).
UNLIMITED_ROLES = frozenset({"org_admin", "admin", "super_admin"})


def administrator_bits(active: bool, role: str | None) -> tuple[bool, bool]:
    """Organization and platform administrator contributions of one account."""
    return active and role in {"org_admin", "super_admin"}, active and role == "super_admin"


async def require_administrator_survivors(
    session: AsyncSession,
    org_id: UUID,
    transitions: list[tuple[bool, bool, bool, bool]],
    *,
    dry_run: bool,
    deleted_here: list[tuple[bool, bool]] | None = None,
) -> None:
    """Check the final batch, allowing a valid replacement in either row order.

    ``deleted_here`` are the administrator bits of archived accounts the restore leaves
    out because they were deleted on this system: that is fine unless it leaves none.

    Application must own the shared lifecycle transaction lock and flush all
    accepted rows first. Preview is advisory and projects the same accepted
    transitions over current counts; application revalidates under the lock.
    A fresh disabled profile alone is not an existing administrator removal.
    """
    removed_org = any(before_org and not after_org for before_org, _, after_org, _ in transitions)
    removed_platform = any(
        before_platform and not after_platform
        for _, before_platform, _, after_platform in transitions
    )
    lacks_org = any(org for org, _ in deleted_here or [])
    lacks_platform = any(platform for _, platform in deleted_here or [])
    if not (removed_org or removed_platform or lacks_org or lacks_platform):
        return
    active = (User.deleted_at.is_(None), User.is_active.is_(True))
    org_count = await session.scalar(
        select(func.count(User.id)).where(
            *active,
            User.organization_id == org_id,
            User.role.in_(("org_admin", "super_admin")),
        )
    )
    platform_count = await session.scalar(
        select(func.count(User.id)).where(
            *active,
            User.role == "super_admin",
        )
    )
    # COUNT always returns one non-null scalar for these aggregate queries.
    org_count = cast(int, org_count)
    platform_count = cast(int, platform_count)
    if dry_run:
        org_count += sum(
            int(after_org) - int(before_org) for before_org, _, after_org, _ in transitions
        )
        platform_count += sum(
            int(after_platform) - int(before_platform)
            for _, before_platform, _, after_platform in transitions
        )
    if removed_platform and platform_count <= 0:
        raise AccountSecurityFormatError(
            "Vault restore would disable the last active platform super administrator."
        )
    if removed_org and org_count <= 0:
        raise AccountSecurityFormatError(
            "Vault restore would disable the last active administrator of this organization."
        )
    if (lacks_platform and platform_count <= 0) or (lacks_org and org_count <= 0):
        raise AccountSecurityFormatError(
            "The administrator in this backup was deleted on this system, and the restore "
            "would leave no active one. Create an administrator first, then restore."
        )


def _fail() -> NoReturn:
    raise AccountSecurityFormatError("Incomplete or invalid portable account-security data.")


def _record(value: object, fields: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict) or not set(fields) <= value.keys():
        _fail()
    return {key: value[key] for key in fields}


def _uuid(value: object) -> str:
    if not isinstance(value, (str, UUID)):
        _fail()
    try:
        canonical = str(UUID(str(value)))
    except (ValueError, AttributeError):
        _fail()
    if str(value) != canonical:
        _fail()
    return canonical


def _string(value: object, maximum: int, *, nullable: bool = False, empty: bool = True) -> None:
    if nullable and value is None:
        return
    if not isinstance(value, str) or len(value) > maximum or (not empty and not value):
        _fail()


def _boolean(value: object) -> None:
    if type(value) is not bool:
        _fail()


def _integer(value: object, maximum: int, *, minimum: int = 0, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if type(value) is not int or not minimum <= value <= maximum:
        _fail()


def _time(value: object) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and len(value) <= 40:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            _fail()
    else:
        _fail()
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        _fail()
    return parsed


def _json_object(value: object) -> None:
    if not isinstance(value, dict):
        _fail()
    try:
        encoded = json.dumps(value, allow_nan=False).encode()
    except (ValueError, TypeError, RecursionError):
        _fail()
    if len(encoded) > 65536:
        _fail()


def left_out_fields(record: object) -> set[str]:
    """The fields that do not hold what the source had, because it could not open them."""
    marks = record.get(VAULT_LEFT_OUT) if isinstance(record, dict) else None
    if marks is None:
        return set()
    if not isinstance(marks, list) or not all(
        isinstance(mark, list) and len(mark) == 1 and isinstance(mark[0], str) for mark in marks
    ):
        _fail()
    return {mark[0] for mark in marks}


def _carry_marks(row: dict[str, Any], record: object, allowed: tuple[str, ...]) -> set[str]:
    left_out = left_out_fields(record)
    if not left_out <= set(allowed) or any(
        row[field] is not None for field in left_out - {"status", "is_active"}
    ):
        _fail()
    if left_out:
        row[VAULT_LEFT_OUT] = [[field] for field in sorted(left_out)]
    return left_out


def without_left_out(row: dict[str, Any]) -> dict[str, Any]:
    """The record for a row that is already here: it keeps its own value of these."""
    return {key: value for key, value in row.items() if key not in left_out_fields(row)}


def _opens(value: str) -> tuple[bool, str | None]:
    try:
        return True, decrypt_field(value)
    except InvalidToken:
        return False, None


def validate_provider(record: object, org_id: UUID) -> dict[str, Any]:
    row = _record(record, PROVIDER_FIELDS)
    if _carry_marks(row, record, (*PROVIDER_SECRETS, "status")) and row["status"] != "inactive":
        _fail()  # never switched on without its secret
    row["id"] = _uuid(row["id"])
    if _uuid(row["organization_id"]) != str(org_id):
        _fail()
    for field in ("protocol", "status", "default_role"):
        _string(row[field], 20, empty=False)
    if row["protocol"] not in {"oidc", "saml", "ldap"}:
        _fail()
    if row["status"] not in {"active", "inactive", "testing"} or row["default_role"] not in ROLES:
        _fail()
    for field, size in {"name": 255, "slug": 100, "default_role": 20}.items():
        _string(row[field], size, empty=False)
    for field in ("ldap_use_tls", "jit_provisioning"):
        _boolean(row[field])
    _integer(row["display_order"], 2**31 - 1, minimum=-(2**31))
    for field in ("attribute_mapping", "role_mapping", "extra_settings"):
        _json_object(row[field])
    if "trust_idp_mfa" in row["extra_settings"]:
        _boolean(row["extra_settings"]["trust_idp_mfa"])
    for field, maximum in (
        ("description", 65536),
        ("icon_url", 512),
        ("oidc_issuer", 512),
        ("oidc_client_id", 255),
        ("oidc_client_secret", 512),
        ("oidc_scopes", 500),
        ("oidc_discovery_url", 512),
        ("saml_entity_id", 512),
        ("saml_sso_url", 512),
        ("saml_slo_url", 512),
        ("saml_certificate", 65536),
        ("saml_signing_key", 65536),
        ("saml_name_id_format", 255),
        ("ldap_url", 512),
        ("ldap_bind_dn", 512),
        ("ldap_bind_password", 512),
        ("ldap_base_dn", 512),
        ("ldap_user_search_filter", 512),
        ("ldap_group_search_filter", 512),
        ("ldap_tls_ca_cert", 65536),
    ):
        _string(row[field], maximum, nullable=True)
    # The live OIDC/LDAP columns are VARCHAR(512), including the field cipher
    # envelope. Legacy plaintext can fit the source column but overflow after
    # re-encryption. Check the actual encoder's expansion (including UTF-8),
    # discard this temporary ciphertext, and refuse an unrestorable export.
    # Widening those columns is a separate schema/migration compatibility task.
    for field in ("oidc_client_secret", "ldap_bind_password"):
        if row[field] is not None and len(encrypt_field(row[field])) > 512:
            raise AccountSecurityFormatError(
                "Provider secret exceeds destination encrypted storage capacity; resolve the storage limit before vault recovery."
            )
    # Version2 provider fields explicitly carry plaintext after one source
    # decryption. A provider can legitimately issue a secret whose text starts
    # with the storage prefix; content is not an encryption-state marker here.
    # Portable MFA seeds have a separate canonical base32 contract.
    return row


def validate_user(
    record: object, org_id: UUID, providers: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    row = _record(record, USER_FIELDS)
    left_out = _carry_marks(row, record, (*USER_SEEDS, "is_active"))
    if left_out - {"mfa_pending_secret"} and row["is_active"] is not False:
        _fail()  # never active without the second factor it had
    row["id"] = _uuid(row["id"])
    if _uuid(row["organization_id"]) != str(org_id):
        _fail()
    for field, size in (("username", 100), ("email", 255)):
        _string(row[field], size, empty=False)
    _string(row["full_name"], 255, nullable=True)
    _string(row["language"], 10, empty=False)
    _json_object(row["preferences"])
    _string(row["role"], 20, empty=False)
    if row["role"] not in ROLES:
        _fail()
    for field in ("is_active", "is_verified", "mfa_enabled"):
        _boolean(row[field])
    _integer(row["token_version"], 2**31 - 2)
    _integer(row["failed_login_attempts"], 2**31 - 1)
    _integer(row["mfa_last_totp_step"], 2**63 - 1, nullable=True)
    for field in ("last_login", "locked_until"):
        value = _time(row[field])
        row[field] = value.isoformat() if value else None
    for field in USER_SEEDS:
        require_portable_seed(row[field])
    for field in ("mfa_backup_codes", "mfa_pending_backup_codes"):
        require_backup_code_hashes(row[field])
    if row["mfa_enabled"] != bool(row["mfa_secret"]):
        _fail()
    if row["mfa_secret"] is None and row["mfa_backup_codes"] is not None:
        _fail()
    if (row["mfa_pending_secret"] is None) != (row["mfa_pending_backup_codes"] is None):
        _fail()
    mode = row["auth_provider"]
    _string(mode, 50, nullable=True, empty=False)
    external = mode in {"oidc", "saml", "ldap"}
    if external:
        _string(row["external_id"], 512, empty=False)
        row["sso_provider_id"] = _uuid(row["sso_provider_id"])
        provider = providers.get(row["sso_provider_id"])
        if provider is None or provider["protocol"] != mode:
            _fail()
    elif (
        mode not in {None, "local"}
        or row["external_id"] is not None
        or row["sso_provider_id"] is not None
    ):
        _fail()
    require_password_hash(
        row["hashed_password"], active=row["is_active"], external_binding_validated=external
    )
    return row


def validate_snapshot(data: object, org_id: UUID) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("account_security_format") != FORMAT:
        raise AccountSecurityFormatError(
            "This archive lacks complete account security; re-export a supported full vault."
        )
    # An older vault has no list of deleted sites, and no grant on one either.
    deleted_sites = data.get("deleted_sites", [])
    for records in (*(data.get(key) for key in SNAPSHOT_LISTS), deleted_sites):
        if not isinstance(records, list):
            _fail()
    providers = {}
    for record in data["sso_providers"]:
        row = validate_provider(record, org_id)
        if row["id"] in providers:
            _fail()
        providers[row["id"]] = row
    users, external_bindings = {}, set()
    for record in data["users"]:
        row = validate_user(record, org_id, providers)
        if row["id"] in users:
            _fail()
        if row["sso_provider_id"] is not None:
            binding = (row["sso_provider_id"], row["external_id"])
            if binding in external_bindings:
                _fail()
            external_bindings.add(binding)
        users[row["id"]] = row
    grants, ids, pairs = [], set(), set()
    for record in data["user_site_access"]:
        row = _record(record, GRANT_FIELDS)
        for field in ("id", "user_id", "site_id"):
            row[field] = _uuid(row[field])
        _string(row["access_level"], 20, nullable=True, empty=False)
        pair = (row["user_id"], row["site_id"])
        if (
            row["id"] in ids
            or pair in pairs
            or row["user_id"] not in users
            or row["access_level"] not in {None, "read", "write", "admin"}
        ):
            _fail()
        ids.add(row["id"])
        pairs.add(pair)
        grants.append(row)
    sites = {}
    for record in deleted_sites:
        row = _record(record, DELETED_SITE_FIELDS)
        row["id"] = _uuid(row["id"])
        _string(row["name"], 255, empty=False)
        _string(row["slug"], 100, empty=False)
        deleted_at = _time(row["deleted_at"])
        if (
            _uuid(row["organization_id"]) != str(org_id)
            or deleted_at is None
            or row["id"] in sites
            or row["id"] not in {grant["site_id"] for grant in grants}
        ):
            _fail()
        row["deleted_at"] = deleted_at.isoformat()
        sites[row["id"]] = row
    return {
        "account_security_format": FORMAT,
        "users": list(users.values()),
        "sso_providers": list(providers.values()),
        "user_site_access": grants,
        "deleted_sites": list(sites.values()),
    }


def _json_rows(query: Select[Any]) -> Function[Any]:
    rows = query.subquery()
    return func.coalesce(
        select(func.jsonb_agg(func.to_jsonb(rows.table_valued()))).scalar_subquery(),
        literal([], type_=JSONB),
    )


async def collect_snapshot(
    session: AsyncSession,
    org_id: UUID,
    *,
    site_id: UUID | None = None,
    secrets: VaultSecrets | None = None,
) -> dict[str, Any]:
    """Read fresh scalar records with one statement, without caller commit.

    ``secrets`` receives what could not be opened.
    """
    secrets = secrets or VaultSecrets()
    users = select(*(getattr(User, field) for field in USER_FIELDS)).where(
        User.organization_id == org_id,
        User.deleted_at.is_(None),
    )
    if site_id is not None:
        users = users.where(
            User.id.in_(
                select(UserSiteAccess.user_id)
                .join(
                    Site,
                    Site.id == UserSiteAccess.site_id,
                )
                .where(
                    Site.id == site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
                )
            )
        )
    chosen_users = users.cte("vault_security_users")
    providers = select(*(getattr(SSOProvider, field) for field in PROVIDER_FIELDS)).where(
        SSOProvider.organization_id == org_id,
        SSOProvider.deleted_at.is_(None),
    )
    grants = (
        select(
            *(getattr(UserSiteAccess, field) for field in GRANT_FIELDS),
            Site.organization_id.label("site_org"),
            Site.deleted_at.label("site_deleted"),
            Site.name.label("site_name"),
            Site.slug.label("site_slug"),
        )
        .select_from(UserSiteAccess)
        .join(chosen_users, chosen_users.c.id == UserSiteAccess.user_id)
        .outerjoin(
            Site,
            Site.id == UserSiteAccess.site_id,
        )
    )
    if site_id is not None:
        grants = grants.where(UserSiteAccess.site_id == site_id)
    statement = select(
        _json_rows(select(chosen_users)).label("users"),
        _json_rows(providers).label("sso_providers"),
        _json_rows(grants).label("user_site_access"),
    )
    snapshot = dict((await session.execute(statement)).mappings().one())
    for row in snapshot["users"]:
        for field in USER_SEEDS:
            # A setup that was never finished protects nothing yet, so losing it is no news.
            opened, row[field] = secrets.open(
                row, [field], row[field], "users", decrypt_field, named=field == "mfa_secret"
            )
            if not opened:
                row.update(dict.fromkeys(_WITH_SEED[field]))
    for row in snapshot["sso_providers"]:
        # PostgreSQL SAEnum stores the declared member name; the portable
        # format uses the public enum value. Unknown imported values are not
        # normalized here: validation below accepts only explicit values.
        row["protocol"] = row["protocol"].lower()
        row["status"] = row["status"].lower()
        for field in PROVIDER_SECRETS:
            _, row[field] = secrets.open(row, [field], row[field], "sso_providers", decrypt_field)
        if VAULT_LEFT_OUT in row and row["status"] != "inactive":
            row["status"] = "inactive"  # nobody can sign in through it without the secret
            row[VAULT_LEFT_OUT].append(["status"])
    deleted_sites = {}
    for row in snapshot["user_site_access"]:
        site = {
            "id": row["site_id"],
            "organization_id": row.pop("site_org"),
            "name": row.pop("site_name"),
            "slug": row.pop("site_slug"),
            "deleted_at": row.pop("site_deleted"),
        }
        if site["organization_id"] != str(org_id):
            _fail()
        if site["deleted_at"] is not None:
            deleted_sites[site["id"]] = site
    snapshot["deleted_sites"] = list(deleted_sites.values())
    for row in snapshot["users"]:
        if row["is_active"] and row["hashed_password"] == NO_PASSWORD_HASH:
            # The validation below refuses it too, but cannot say which account (E342).
            raise ActiveAccountWithoutPassword(str(row["username"] or row["email"]))
        if "mfa_secret" in left_out_fields(row):
            # It must not come back as an account that a password alone opens (E614).
            row["mfa_enabled"] = False
            if row["is_active"]:
                row["is_active"] = False
                row[VAULT_LEFT_OUT].append(["is_active"])
    snapshot["account_security_format"] = FORMAT
    return validate_snapshot(snapshot, org_id)


def destination_fields(record: dict[str, Any], *, provider: bool = False) -> dict[str, Any]:
    """Re-encrypt only validated portable fields under the destination key."""
    row = dict(record)
    for field in PROVIDER_SECRETS if provider else USER_SEEDS:
        if row.get(field) is not None:
            row[field] = encrypt_field(row[field])
    if provider:
        row["protocol"] = SSOProtocol(row["protocol"])
        if "status" in row:
            row["status"] = SSOProviderStatus(row["status"])
        for field in ("oidc_client_secret", "ldap_bind_password"):
            if row.get(field) is not None and len(row[field]) > 512:
                _fail()
    else:
        for field in ("last_login", "locked_until"):
            row[field] = _time(row[field])
    return row


def merge_existing_user(
    archived: dict[str, Any],
    current: User,
    current_grants: set[tuple[str, str | None]],
    archived_grants: set[tuple[str, str | None]],
) -> dict[str, Any]:
    """Refuse identity/authority conflicts and preserve stricter live state.

    Caller must refresh and lock the destination account first and serialize
    all grant/security writers. This helper does not itself acquire locks.
    What the archive could not carry is not in the result: the account keeps its own.
    """
    left_out = left_out_fields(archived)
    for field in ("role", "hashed_password", "mfa_enabled", "auth_provider", "external_id"):
        if field == "mfa_enabled" and "mfa_secret" in left_out:
            continue
        if archived[field] != getattr(current, field):
            raise AccountSecurityFormatError(
                "Account identity or authority conflicts with newer destination state."
            )
    if archived["sso_provider_id"] != (
        str(current.sso_provider_id) if current.sso_provider_id else None
    ):
        _fail()
    if current_grants != archived_grants:
        raise AccountSecurityFormatError(
            "Account site permissions conflict with destination state."
        )
    for field in USER_SEEDS:
        existing = getattr(current, field)
        opened, plain = _opens(existing) if existing is not None else (True, None)
        if field in left_out or not opened:
            continue  # nothing to compare, or a factor nobody can use any more
        require_portable_seed(plain)
        if archived[field] != plain:
            raise AccountSecurityFormatError("Account MFA state conflicts with destination state.")
    _integer(current.token_version, 2**31 - 2)
    _integer(current.failed_login_attempts, 2**31 - 1)
    _integer(current.mfa_last_totp_step, 2**63 - 1, nullable=True)
    _boolean(current.is_active)
    _boolean(current.is_verified)
    row = dict(archived)
    row["is_active"] = current.is_active and (row["is_active"] or "is_active" in left_out)
    row["is_verified"] = row["is_verified"] and current.is_verified
    row["failed_login_attempts"] = max(row["failed_login_attempts"], current.failed_login_attempts)
    for field in ("locked_until", "last_login"):
        times = [t for t in (_time(row[field]), _time(getattr(current, field))) if t is not None]
        row[field] = max(times).isoformat() if times else None
    steps = [s for s in (row["mfa_last_totp_step"], current.mfa_last_totp_step) if s is not None]
    row["mfa_last_totp_step"] = max(steps) if steps else None
    for field in ("mfa_backup_codes", "mfa_pending_backup_codes"):
        archived_codes = require_backup_code_hashes(row[field])
        existing_raw = getattr(current, field)
        existing_codes = require_backup_code_hashes(existing_raw)
        # None and [] both forbid reinstating an archived code, but their
        # distinct stored states are retained for future consistency checks.
        if existing_codes is None or archived_codes is None:
            row[field] = None
        else:
            remaining = set(archived_codes)
            row[field] = json.dumps([code for code in existing_codes if code in remaining])
    for seed, others in _WITH_SEED.items():
        if seed in left_out:
            for field in (seed, *others):
                del row[field]
    return row


def require_same_provider_security(archived: dict[str, Any], current: SSOProvider) -> None:
    """Refuse an older provider's credential, trust or authority configuration."""
    descriptive = {"id", "organization_id", "name", "description", "icon_url", "display_order"}
    left_out = left_out_fields(archived)
    for field in PROVIDER_FIELDS:
        if field in descriptive or field in left_out:
            continue
        value = getattr(current, field)
        if field in ("protocol", "status"):
            value = value.value
        if field in PROVIDER_SECRETS and value is not None:
            opened, value = _opens(value)
            if not opened:
                continue  # nobody can use it here; the archived one takes its place
        if value != archived[field]:
            raise AccountSecurityFormatError(
                "Provider security conflicts with newer destination state."
            )
