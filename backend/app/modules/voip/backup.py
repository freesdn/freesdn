# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""VoIP backup contributor — PBX systems, extensions, ring groups,
config templates (NOT call logs / voicemail recordings).

This is the first MODULE-OWNED backup contributor (the Core one lives
centrally because it crosses module boundaries). It demonstrates the
full pattern module authors follow: a self-contained collect/restore
implementation registered via ``VoIPModule.get_backup_contributor()``.

Scope (the audit's "VoIP — PBX systems, extensions, ring groups,
voicemail config NOT recordings"):

  Included (portable configuration):
    - ``voip.pbx``             — PBX systems (secrets redacted)
    - ``voip.extensions``      — extensions incl. voicemail_enabled flag
    - ``voip.ring_groups``     — ring groups + membership
    - ``voip.config_templates`` — phone provisioning templates
    - ``voip.phones``          — managed phones; a vault carries their saved
                                  logins (a phone's login cannot be re-discovered)

  Excluded (transient / sensitive / instance-tied):
    - ``voip.call_logs``       — CDRs are operational telemetry, not config
    - ``voip.voicemail_messages`` — recordings, not config
    - PBX ``*_enc`` columns    — Fernet ciphertexts tied to this instance's
                                  SECRET_KEY; useless on restore elsewhere AND
                                  a credential-exfil risk in a portable archive
    - ``extensions.voicemail_pin`` — a credential
    - any secret-shaped key inside the ``settings`` JSONB blobs

Tenant scoping: PBX + ConfigTemplate carry ``site_id`` (→ core.sites →
organization_id). Extensions + RingGroups FK to ``pbx_id``. Every
collect query filters to the caller's org via the site join; every
restore verifies the target site / pbx belongs to the caller's org
before writing (mirrors the Core contributor's tenant-isolation
invariants).

Restore order (FK dependency): PBX first (needs a Site, restored by the
``core`` contributor via ``depends_on=("core",)``), THEN extensions +
ring groups (need a PBX), THEN config templates (need a Site), THEN phones
(need a Site; a PBX, extension, controller or template not restored is nulled).
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import select

from app.services.backup_contributors import (
    ContributorPayload,
    NullableFK,
    RejectGuard,
    RestoreResult,
    restore_records,
)
from app.services.backup_contributors.vault_settings import (
    open_record_secrets,
    reseal_record_secrets,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession


# Secret-shaped keys stripped from every settings/feature JSONB blob
# before it enters the archive. Superset of the VoIP service's own
# ``_SENSITIVE_SETTINGS_KEYS`` / ``_GENERIC_SENSITIVE_CACHE_KEYS`` so a
# new secret key added to settings can't silently leak into a backup.
_SECRET_SETTINGS_KEYS = frozenset(
    {
        "api_password",
        "api_key",
        "ami_secret",
        "ami_password",
        "ari_password",
        "web_password",
        "sip_password",
        "sip_secret",
        "secret",
        "password",
        "passwd",
        "ha1",
        "md5secret",
        "auth_password",
        "admin_password",
        "xml_password",
        "pjsip_password",
        "pjsip_secret",
        "authpassword",
        "api_client_secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "private_key",
    }
)


def _redact(blob: Any, *, pvalues: bool = False) -> Any:
    """Recursively drop secret-shaped keys from a JSONB value.

    Lists are walked element-wise (PBX/template settings nest dicts in
    lists — e.g. ``admin_users``, ``line_key_settings``). Non-container
    values pass through. Keys are matched case-insensitively against
    ``_SECRET_SETTINGS_KEYS``; the value is DROPPED (not masked) so the
    archive carries no trace of the secret's length or presence.
    """
    if isinstance(blob, dict):
        # ``pvalues`` also drops the Grandstream password P-values (P2, P34,
        # ...) a template carries in raw_overrides, which no name in
        # _SECRET_SETTINGS_KEYS matches (found in review of 26.11.3). A vault
        # (include_secrets) keeps them, or its restore would lose them.
        from app.core.url_secrets import may_hold_credential
        from app.modules.voip.setting_secrets import is_secret_setting

        return {
            k: _redact(v, pvalues=pvalues)
            for k, v in blob.items()
            if k.lower() not in _SECRET_SETTINGS_KEYS
            and not (
                pvalues
                and (
                    is_secret_setting(k)  # P-value passwords, sippasswd, ...
                    # a server URL with a login in it (server_url, P237)
                    or (isinstance(v, str) and may_hold_credential(v, is_secret_setting))
                )
            )
        }
    if isinstance(blob, list):
        from app.core.url_secrets import may_hold_credential
        from app.modules.voip.setting_secrets import is_secret_setting

        return [
            _redact(v, pvalues=pvalues)
            for v in blob
            if not (pvalues and isinstance(v, str) and may_hold_credential(v, is_secret_setting))
        ]
    return blob


# PBX secret columns, each encrypted INDIVIDUALLY via encrypt_credential (models.py).
# Excluded from a config snapshot; for a vault they're decrypted into the
# passphrase-sealed payload and re-encrypted under the target key at restore.
_PBX_SECRET_ENC_FIELDS = (
    "sip_password_enc",
    "admin_password_enc",
    "xml_password_enc",
    "ami_secret_enc",
    "ari_password_enc",
    "web_password_enc",
    "api_client_secret_enc",
)


# A phone's own secret columns (encrypt_credential each), handled like the PBX ones.
_PHONE_SECRET_ENC_FIELDS = ("sip_password_enc", "admin_password_enc", "xml_password_enc")

# Template fields a vault keeps as stored (so encrypted values in them are opened too).
_TEMPLATE_FIELDS = (
    "sip_settings",
    "network_settings",
    "provisioning_settings",
    "feature_settings",
    "line_key_settings",
    "raw_overrides",
)


def _vault_dec(value: Any) -> Any:
    """Decrypt a single encrypt_credential field for a vault payload (pass through
    plaintext / empty)."""
    from app.core.crypto import decrypt_credential, is_encrypted

    return decrypt_credential(value) if (isinstance(value, str) and is_encrypted(value)) else value


def _template_field(blob: Any, include_secrets: bool) -> Any:
    """Vault keeps a template field intact; a config snapshot drops credentials."""
    return blob if include_secrets else _redact(blob, pvalues=True)


def _without_import_state(settings: Any) -> Any:
    """PBX settings without ``cdr_sync``, the call import's state on this controller.

    Release gate 09: a backup does not carry call history, so the import's checkpoint
    restored with its PBX onto a controller without that history skipped the first
    import's backfill. Without it the next import resumes from the stored calls."""
    if not isinstance(settings, dict) or "cdr_sync" not in settings:
        return settings
    return {k: v for k, v in settings.items() if k != "cdr_sync"}


def _settings_for(blob: Any, include_secrets: bool) -> Any:
    """Vault keeps settings intact (sealed); config snapshot redacts secret keys."""
    return (blob or {}) if include_secrets else _redact(blob or {}, pvalues=True)


class VoipBackupContributor:
    """Backup/restore for the VoIP module's portable configuration."""

    contributor_id: str = "voip"
    # 1.1.0: phones, and the vault side field for encrypted settings values (additive).
    schema_version: str = "1.1.0"
    # Extensions / config templates reference sites + the core contributor
    # restores sites first. PBX rows also reference sites.
    depends_on: tuple[str, ...] = ("core",)
    default_included: bool = True

    # ── collect ────────────────────────────────────────────────────────

    async def collect(
        self,
        session: AsyncSession,
        organization_id: UUID,
        options: dict[str, Any],
    ) -> ContributorPayload:
        from app.models.core import Site
        from app.modules.voip.models import (
            PBX,
            ConfigTemplate,
            Extension,
            Phone,
            RingGroup,
        )

        site_filter = options.get("site_id")
        include_secrets = bool(options.get("include_secrets", False))
        # The organization's live sites, shared by the PBX, template and phone queries.
        org_sites = select(Site.id).where(
            Site.organization_id == organization_id, Site.deleted_at.is_(None)
        )

        # --- PBX (org-scoped via the org's sites) ---
        pbx_q = select(PBX).where(PBX.site_id.in_(org_sites), PBX.deleted_at.is_(None))
        if site_filter:
            pbx_q = pbx_q.where(PBX.site_id == site_filter)
        pbx_rows = (await session.execute(pbx_q)).scalars().all()
        pbx_ids = [p.id for p in pbx_rows]

        pbx_data = [
            {
                "id": str(p.id),
                "site_id": str(p.site_id),
                "name": p.name,
                "description": p.description,
                "pbx_type": p.pbx_type,
                "ip_address": p.ip_address,
                "api_port": p.api_port,
                "sip_port": p.sip_port,
                "is_active": p.is_active,
                # api_client_id is opaque-but-not-secret (like a username);
                # safe to carry so the restored PBX keeps its OAuth app id.
                "api_client_id": p.api_client_id,
                "tls_verify_disabled_acknowledged": p.tls_verify_disabled_acknowledged,
                # Config snapshot: *_enc secrets excluded (operator re-enters). Vault:
                # decrypted into the passphrase-sealed payload; re-encrypted at restore.
                **(
                    {f: _vault_dec(getattr(p, f, None)) for f in _PBX_SECRET_ENC_FIELDS}
                    if include_secrets
                    else {}
                ),
                "settings": _settings_for(_without_import_state(p.settings), include_secrets),
            }
            for p in pbx_rows
        ]

        # --- Extensions (scoped via pbx_id IN org's PBXes) ---
        ext_data: list[dict[str, Any]] = []
        if pbx_ids:
            ext_rows = (
                (
                    await session.execute(
                        select(Extension).where(
                            Extension.pbx_id.in_(pbx_ids),
                            Extension.deleted_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            ext_data = [
                {
                    "id": str(e.id),
                    "pbx_id": str(e.pbx_id),
                    # user_id is carried but verified on restore (the user
                    # must exist in the target org or it's nulled).
                    "user_id": str(e.user_id) if e.user_id else None,
                    "extension_number": e.extension_number,
                    "display_name": e.display_name,
                    "caller_id_name": e.caller_id_name,
                    "caller_id_number": e.caller_id_number,
                    # voicemail_enabled is config; voicemail_pin is a credential —
                    # excluded from a config snapshot, included (plaintext) in a vault.
                    "voicemail_enabled": e.voicemail_enabled,
                    **({"voicemail_pin": e.voicemail_pin} if include_secrets else {}),
                    "is_active": e.is_active,
                    "settings": _settings_for(e.settings, include_secrets),
                }
                for e in ext_rows
            ]

        # --- Ring groups (scoped via pbx_id) ---
        rg_data: list[dict[str, Any]] = []
        if pbx_ids:
            rg_rows = (
                (
                    await session.execute(
                        select(RingGroup).where(
                            RingGroup.pbx_id.in_(pbx_ids),
                            RingGroup.deleted_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            rg_data = [
                {
                    "id": str(r.id),
                    "pbx_id": str(r.pbx_id),
                    "name": r.name,
                    "description": r.description,
                    "group_number": r.group_number,
                    "ring_strategy": r.ring_strategy,
                    "ring_time": r.ring_time,
                    "members": r.members or [],
                    "is_active": r.is_active,
                    "settings": _redact(r.settings or {}, pvalues=True),
                }
                for r in rg_rows
            ]

        # --- Config templates (org-scoped via the org's sites) ---
        ct_q = select(ConfigTemplate).where(
            ConfigTemplate.site_id.in_(org_sites), ConfigTemplate.deleted_at.is_(None)
        )
        if site_filter:
            ct_q = ct_q.where(ConfigTemplate.site_id == site_filter)
        ct_rows = (await session.execute(ct_q)).scalars().all()
        ct_data = [
            {
                "id": str(c.id),
                "site_id": str(c.site_id),
                "name": c.name,
                "description": c.description,
                "vendor": c.vendor,
                "model_pattern": c.model_pattern,
                "is_default": c.is_default,
                # A vault (include_secrets) keeps templates exactly as stored, so
                # a restore loses nothing; a config-only snapshot drops every
                # recognized credential and ALL raw P-value overrides, since a
                # Grandstream password can sit under a P-value no list names
                # (found in review of 26.11.3).
                "sip_settings": _template_field(c.sip_settings or {}, include_secrets),
                "network_settings": _template_field(c.network_settings or {}, include_secrets),
                "provisioning_settings": _template_field(
                    c.provisioning_settings or {}, include_secrets
                ),
                "feature_settings": _template_field(c.feature_settings or {}, include_secrets),
                "line_key_settings": _template_field(c.line_key_settings or [], include_secrets),
                "raw_overrides": (c.raw_overrides or {}) if include_secrets else {},
                "firmware_version": c.firmware_version,
            }
            for c in ct_rows
        ]

        # --- Phones (org-scoped via the org's sites) ---
        # A vault carries a phone's saved logins (its *_enc columns and the admin
        # login in settings); a config snapshot drops them like every other secret.
        # An open provisioning window is never carried.
        phone_q = select(Phone).where(Phone.site_id.in_(org_sites), Phone.deleted_at.is_(None))
        if site_filter:
            phone_q = phone_q.where(Phone.site_id == site_filter)
        phone_rows = (await session.execute(phone_q)).scalars().all()
        phone_data = [
            {
                "id": str(ph.id),
                "site_id": str(ph.site_id),
                "pbx_id": str(ph.pbx_id) if ph.pbx_id else None,
                "extension_id": str(ph.extension_id) if ph.extension_id else None,
                "controller_id": str(ph.controller_id) if ph.controller_id else None,
                "config_template_id": (
                    str(ph.config_template_id) if ph.config_template_id else None
                ),
                "name": ph.name,
                "description": ph.description,
                "ip_address": ph.ip_address,
                "mac_address": ph.mac_address,
                "mac_review": ph.mac_review,
                "vendor": ph.vendor,
                "model": ph.model,
                "firmware_version": ph.firmware_version,
                "serial_number": ph.serial_number,
                "lifecycle_state": ph.lifecycle_state,
                "discovery_method": ph.discovery_method,
                "subnet": ph.subnet,
                "vlan_id": ph.vlan_id,
                "location": ph.location,
                "tags": ph.tags,
                "use_ssl": ph.use_ssl,
                "acknowledge_plaintext": ph.acknowledge_plaintext,
                **(
                    {f: _vault_dec(getattr(ph, f, None)) for f in _PHONE_SECRET_ENC_FIELDS}
                    if include_secrets
                    else {}
                ),
                "settings": _settings_for(ph.settings, include_secrets),
            }
            for ph in phone_rows
        ]

        if include_secrets:
            # Encrypted values inside the blobs a vault keeps as stored: opened into
            # the sealed payload, encrypted again under the target's key at restore.
            for rec in [*pbx_data, *ext_data, *phone_data]:
                open_record_secrets(rec, ("settings",))
            for rec in ct_data:
                open_record_secrets(rec, _TEMPLATE_FIELDS)

        data = {
            "pbx": pbx_data,
            "extensions": ext_data,
            "ring_groups": rg_data,
            "config_templates": ct_data,
            "phones": phone_data,
        }
        counts = {k: len(v) for k, v in data.items()}

        return ContributorPayload(
            schema_version=self.schema_version,
            counts=counts,
            data=data,
            metadata={
                "captured_at": time.time(),
                "source": "voip_contributor.collect",
                "secrets_excluded": True,
            },
        )

    # ── restore ────────────────────────────────────────────────────────

    async def restore(
        self,
        session: AsyncSession,
        organization_id: UUID,
        payload: ContributorPayload,
        *,
        dry_run: bool,
        options: dict[str, Any],
    ) -> RestoreResult:
        from app.models.core import Controller, Site, User
        from app.modules.voip.models import (
            PBX,
            ConfigTemplate,
            Extension,
            Phone,
            RingGroup,
        )

        start = time.monotonic()
        result = RestoreResult(
            contributor_id=self.contributor_id,
            status="dry_run_ok" if dry_run else "ok",
        )
        overwrite = options.get("overwrite_existing", False)
        include_secrets = bool(options.get("include_secrets", False))
        data = payload.data
        # Archives from before release gate 09 carry the call import's state.
        for rec in data.get("pbx", []):
            if isinstance(rec, dict) and "settings" in rec:
                rec["settings"] = _without_import_state(rec["settings"])

        # Vault restore: the PBX *_enc fields arrived DECRYPTED in the passphrase-sealed
        # payload. Re-encrypt them under THIS instance's key before they touch the DB.
        if include_secrets:
            from app.core.crypto import encrypt_credential, is_encrypted

            for rec in data.get("pbx", []):
                for f in _PBX_SECRET_ENC_FIELDS:
                    v = rec.get(f)
                    if isinstance(v, str) and v and not is_encrypted(v):
                        rec[f] = encrypt_credential(v)
            for rec in data.get("phones", []):
                if not isinstance(rec, dict):
                    continue
                for f in _PHONE_SECRET_ENC_FIELDS:
                    v = rec.get(f)
                    if isinstance(v, str) and v and not is_encrypted(v):
                        rec[f] = encrypt_credential(v)
            for key in ("pbx", "extensions", "config_templates", "phones"):
                for rec in data.get(key, []):
                    if isinstance(rec, dict):
                        reseal_record_secrets(rec)

        # Pre-load the set of site ids that belong to this org — every
        # PBX / ConfigTemplate restore must reference one of these or
        # it's rejected as cross-tenant.
        org_site_ids = {
            str(s)
            for s in (
                await session.execute(
                    select(Site.id).where(
                        Site.organization_id == organization_id,
                        Site.deleted_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        }
        # User ids (for nulling dangling extension.user_id references).
        valid_user_ids = {
            str(u)
            for u in (
                await session.execute(
                    select(User.id).where(
                        User.organization_id == organization_id, User.deleted_at.is_(None)
                    )
                )
            )
            .scalars()
            .all()
        }

        # --- PBX first (FK target for extensions + ring groups) ---
        # blocked_fields mirrors the Core contributor's policy: never let
        # a restore overwrite identity / encrypted columns. PBX secrets
        # are already absent from the archive; this is belt-and-braces.
        restored_pbx_ids = await restore_records(
            session,
            model_cls=PBX,
            records=data.get("pbx", []),
            result=result,
            resource="pbx",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[RejectGuard("site_id", org_site_ids, "cross-tenant")],
            # Config snapshot blocks the *_enc secrets (belt-and-braces; they aren't in
            # the archive anyway). Vault restores them (re-encrypted above).
            blocked_fields=(
                set()
                if include_secrets
                else {
                    "ami_secret_enc",
                    "ari_password_enc",
                    "web_password_enc",
                    "api_client_secret_enc",
                }
            ),
        )

        # --- Extensions (need a valid pbx_id; null dangling user_id) ---
        restored_ext_ids = await restore_records(
            session,
            model_cls=Extension,
            records=data.get("extensions", []),
            result=result,
            resource="extensions",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[RejectGuard("pbx_id", restored_pbx_ids, "orphan")],
            nullable_fks=[NullableFK("user_id", valid_user_ids)],
            blocked_fields=(set() if include_secrets else {"voicemail_pin"}),
        )

        # --- Ring groups (need a valid pbx_id) ---
        await restore_records(
            session,
            model_cls=RingGroup,
            records=data.get("ring_groups", []),
            result=result,
            resource="ring_groups",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[RejectGuard("pbx_id", restored_pbx_ids, "orphan")],
        )

        # --- Config templates (org-scoped via site_id) ---
        restored_ct_ids = await restore_records(
            session,
            model_cls=ConfigTemplate,
            records=data.get("config_templates", []),
            result=result,
            resource="config_templates",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[RejectGuard("site_id", org_site_ids, "cross-tenant")],
        )

        # --- Phones last (a site of this org; other references are nulled if absent) ---
        phones = [r for r in data.get("phones", []) if isinstance(r, dict)]
        if phones:
            # One live phone per MAC on the instance (ix_phones_mac_address). A phone
            # whose MAC another live phone already holds is skipped with a warning:
            # a failed row would roll back this contributor's whole restore.
            macs = {
                str(r["mac_address"])
                for r in phones
                if r.get("mac_address") and not r.get("mac_review")
            }
            holders: dict[str, str] = {}
            if macs:
                rows = await session.execute(
                    select(Phone.id, Phone.mac_address).where(
                        Phone.mac_address.in_(macs),
                        Phone.deleted_at.is_(None),
                        Phone.mac_review.is_(None),
                    )
                )
                holders = {str(mac): str(pid) for pid, mac in rows.all()}
            kept = []
            for rec in phones:
                holder = holders.get(str(rec.get("mac_address")))
                if (
                    holder is not None
                    and holder != str(rec.get("id"))
                    and not rec.get("mac_review")
                ):
                    result.warnings.append(
                        f"phones {rec.get('id')}: another phone already has this MAC "
                        "address — skipped."
                    )
                    continue
                kept.append(rec)
            org_controller_ids = (
                {
                    str(c)
                    for c in (
                        await session.execute(
                            select(Controller.id).where(
                                Controller.site_id.in_([UUID(s) for s in org_site_ids]),
                                Controller.deleted_at.is_(None),
                            )
                        )
                    )
                    .scalars()
                    .all()
                }
                if org_site_ids
                else set()
            )
            await restore_records(
                session,
                model_cls=Phone,
                records=kept,
                result=result,
                resource="phones",
                dry_run=dry_run,
                overwrite=overwrite,
                reject_guards=[RejectGuard("site_id", org_site_ids, "cross-tenant")],
                nullable_fks=[
                    NullableFK("pbx_id", restored_pbx_ids),
                    NullableFK("extension_id", restored_ext_ids),
                    NullableFK("controller_id", org_controller_ids),
                    NullableFK("config_template_id", restored_ct_ids),
                ],
                # An archive never reopens an unsigned provisioning window; a config
                # snapshot carries no phone secrets (belt-and-braces).
                blocked_fields={"provisioning_open_until"}
                | (set() if include_secrets else set(_PHONE_SECRET_ENC_FIELDS)),
            )

        if not dry_run:
            await session.flush()
        result.duration_sec = time.monotonic() - start
        return result


__all__ = ["VoipBackupContributor"]
