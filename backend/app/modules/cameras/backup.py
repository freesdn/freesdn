# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Cameras backup contributor — NVRs, cameras (channels), groups, views,
recording-schedule templates (NOT footage / events / health telemetry).

Second module-owned contributor. Uses the shared ``restore_records``
helper so the tenant-isolation + FK-ordering logic lives in one place
(see ``app/services/backup_contributors/restore_helpers.py``).

Scope (the audit's "Cameras — NVRs, channels, motion config NOT footage"):

  Included (portable configuration):
    - cameras.nvrs                        (secrets redacted)
    - cameras.cameras                     (the "channels"; secrets redacted)
    - cameras.camera_groups + members     (organizational grouping)
    - cameras.camera_views                (saved multi-view layouts)
    - cameras.recording_schedule_templates (motion / retention config)

  Excluded:
    - cameras.recordings                  (footage — not config)
    - cameras.camera_events               (motion/alert telemetry)
    - cameras.camera_health_snapshots     (bandwidth/health telemetry)
    - cameras.camera_reports              (generated reports)
    - cameras.camera_access_grants        (per-user ACLs — instance-tied;
                                           deferred to a later contributor)
    - Camera/NVR ``password_encrypted``   (Fernet ciphertext tied to this
                                           instance's key; re-entered after
                                           restore)
    - any secret-shaped key in settings JSONB
    - a login in a stream or snapshot address

Tenant scoping: Camera + NVR + CameraGroup + CameraView +
RecordingScheduleTemplate all carry a DIRECT ``organization_id`` column
(simpler than VoIP's site-join). Restore forces ``organization_id`` to
the caller's org on every insert and rejects records claiming a
different org. ``site_id`` (non-null FK on Camera + NVR) is validated
against the caller's org sites.

Restore order (FK dependency): NVR → Camera (nvr_id nullable FK) →
CameraGroup → CameraGroupMember (group_id + camera_id) → CameraView →
RecordingScheduleTemplate. Sites + controllers come from the ``core``
contributor (``depends_on=("core",)``).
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
    StoredLogin,
    restore_records,
)
from app.services.backup_contributors.restore_helpers import add_login_fingerprints, dropping
from app.services.backup_contributors.vault_settings import (
    VaultSecrets,
    reseal_record_secrets,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from sqlalchemy.ext.asyncio import AsyncSession


_SECRET_SETTINGS_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "api_key",
        "token",
        "access_token",
        "refresh_token",
        "private_key",
        "rtsp_password",
        "stream_encryption_key",
        "onvif_password",
        "auth_password",
        "admin_password",
        # A plate reader's, sealed. Who edits the file cannot read it, but could name
        # another service that gets it.
        "api_key_encrypted",
    }
)


def _redact(blob: Any) -> Any:
    if isinstance(blob, dict):
        return {k: _redact(v) for k, v in blob.items() if k.lower() not in _SECRET_SETTINGS_KEYS}
    if isinstance(blob, list):
        return [_redact(v) for v in blob]
    return blob


_ADDRESS_FIELDS = ("rtsp_main_stream", "rtsp_sub_stream", "snapshot_url")
_ADDRESS_LEFT_OUT = (
    "{} camera(s) are in this backup without a stream or snapshot address, because it may hold "
    "a password. A restore leaves that address as it is on a camera that still exists. On one "
    "that it creates, enter the address again."
)


def _bare(url: Any) -> Any:
    """A stream or snapshot address as a config snapshot has it: no login typed into it."""
    from app.modules.cameras.service import _without_url_login

    return _without_url_login(url) if url else url


_NVR_LOGINS = (
    StoredLogin(
        ("ip_address", "port", "vendor", "device_type", "username"), ("password_encrypted",)
    ),
)
#: The recorder too: without it the login goes to the camera's own address. And the streams:
#: at the snapshot's address the live video would fail.
_CAMERA_LOGINS = (
    StoredLogin(
        (
            *("ip_address", "port", "web_port", "vendor", "device_type", "username"),
            *("nvr_id", "channel_id", *_ADDRESS_FIELDS),
        ),
        ("password_encrypted",),
    ),
    # The plate reader's key and its service.
    StoredLogin(("settings.lpr_config.api_url",), ("settings.lpr_config.api_key_encrypted",)),
)
#: What a config snapshot carries without its secrets.
_NVR_REDACTED: dict[str, Callable[[Any], Any]] = {"settings": _redact}
_CAMERA_REDACTED = {**_NVR_REDACTED, **dict.fromkeys(_ADDRESS_FIELDS, _bare)}


def _addresses_for(camera: Any, include_secrets: bool) -> dict[str, str | None]:
    """The camera's stored stream and snapshot addresses.

    The config snapshot carries them without a login typed into them (the camera's own
    login is added when a stream is opened; a camera that exists keeps the typed one). One
    that may still hold a secret (``?password=...``) is left out whole, not set to null:
    restored over a camera that exists, null would clear its working address.
    """
    from app.core.url_secrets import may_hold_credential
    from app.modules.cameras.schemas import stream_param_is_secret

    out: dict[str, str | None] = {}
    for field in _ADDRESS_FIELDS:
        url = getattr(camera, field)
        if url and not include_secrets:
            url = _bare(url)
            if may_hold_credential(url, stream_param_is_secret):
                continue
        out[field] = url
    return out


def _settings_for(blob: Any, include_secrets: bool) -> Any:
    """Vault keeps settings intact (sealed); config snapshot redacts secret keys."""
    return (blob or {}) if include_secrets else _redact(blob or {})


class CamerasBackupContributor:
    """Backup/restore for the Cameras module's portable configuration."""

    contributor_id: str = "cameras"
    # 1.1.0: the vault side field for encrypted settings values (additive).
    schema_version: str = "1.1.0"
    depends_on: tuple[str, ...] = ("core",)
    default_included: bool = True

    # ── collect ────────────────────────────────────────────────────────

    async def collect(
        self,
        session: AsyncSession,
        organization_id: UUID,
        options: dict[str, Any],
    ) -> ContributorPayload:
        from app.modules.cameras.models import (
            NVR,
            Camera,
            CameraGroup,
            CameraGroupMember,
            CameraView,
            RecordingScheduleTemplate,
        )

        site_filter = options.get("site_id")
        include_secrets = bool(options.get("include_secrets", False))

        # --- NVRs (direct org column) ---
        nvr_q = select(NVR).where(
            NVR.organization_id == organization_id,
            NVR.deleted_at.is_(None),
        )
        if site_filter:
            nvr_q = nvr_q.where(NVR.site_id == site_filter)
        nvr_rows = (await session.execute(nvr_q)).scalars().all()
        nvr_data = [
            {
                "id": str(n.id),
                "site_id": str(n.site_id),
                "controller_id": str(n.controller_id) if n.controller_id else None,
                "organization_id": str(n.organization_id),
                "name": n.name,
                "description": n.description,
                "ip_address": n.ip_address,
                "port": n.port,
                "mac_address": n.mac_address,
                "vendor": n.vendor,
                "model": n.model,
                "firmware_version": n.firmware_version,
                "serial_number": n.serial_number,
                "device_type": n.device_type,
                "username": n.username,  # password_encrypted excluded unless vault
                "external_device_id": n.external_device_id,
                "channel_count": n.channel_count,
                "settings": _settings_for(n.settings, include_secrets),
            }
            for n in nvr_rows
        ]

        # --- Cameras (the "channels") ---
        cam_q = select(Camera).where(
            Camera.organization_id == organization_id,
            Camera.deleted_at.is_(None),
        )
        if site_filter:
            cam_q = cam_q.where(Camera.site_id == site_filter)
        cam_rows = (await session.execute(cam_q)).scalars().all()
        cam_data = [
            {
                "id": str(c.id),
                "site_id": str(c.site_id),
                "nvr_id": str(c.nvr_id) if c.nvr_id else None,
                "controller_id": str(c.controller_id) if c.controller_id else None,
                "organization_id": str(c.organization_id),
                "channel_id": c.channel_id,
                "name": c.name,
                "description": c.description,
                "camera_type": c.camera_type,
                "ip_address": c.ip_address,
                "port": c.port,
                "web_port": c.web_port,
                "mac_address": c.mac_address,
                "vendor": c.vendor,
                "model": c.model,
                "firmware_version": c.firmware_version,
                "serial_number": c.serial_number,
                **_addresses_for(c, include_secrets),
                "device_type": c.device_type,
                "username": c.username,  # password_encrypted excluded unless vault
                "has_ptz": c.has_ptz,
                "has_audio": c.has_audio,
                "has_two_way_audio": c.has_two_way_audio,
                "has_ir": c.has_ir,
                "resolution_width": c.resolution_width,
                "resolution_height": c.resolution_height,
                "motion_detection_enabled": c.motion_detection_enabled,
                "location": c.location,
                "floor": c.floor,
                "settings": _settings_for(c.settings, include_secrets),
            }
            for c in cam_rows
        ]

        # --- Camera groups + members ---
        grp_rows = (
            (
                await session.execute(
                    select(CameraGroup).where(
                        CameraGroup.organization_id == organization_id,
                        CameraGroup.deleted_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        grp_ids = [g.id for g in grp_rows]
        grp_data = [
            {
                "id": str(g.id),
                "organization_id": str(g.organization_id),
                "name": g.name,
                "description": g.description,
                "color": g.color,
                "icon": g.icon,
                "sort_order": g.sort_order,
                "is_default": g.is_default,
            }
            for g in grp_rows
        ]
        member_data: list[dict[str, Any]] = []
        if grp_ids:
            member_rows = (
                (
                    await session.execute(
                        select(CameraGroupMember).where(
                            CameraGroupMember.group_id.in_(grp_ids),
                        )
                    )
                )
                .scalars()
                .all()
            )
            member_data = [
                {
                    "id": str(m.id),
                    "group_id": str(m.group_id),
                    "camera_id": str(m.camera_id),
                    "sort_order": m.sort_order,
                }
                for m in member_rows
            ]

        # --- Camera views ---
        view_rows = (
            (
                await session.execute(
                    select(CameraView).where(
                        CameraView.organization_id == organization_id,
                        CameraView.deleted_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        view_data = [
            {
                "id": str(v.id),
                "organization_id": str(v.organization_id),
                "user_id": str(v.user_id) if v.user_id else None,
                "name": v.name,
                "description": v.description,
                "layout": v.layout,
                "camera_ids": [str(cid) for cid in (v.camera_ids or [])],
                "filters": _redact(v.filters or {}),
                "is_default": v.is_default,
                "is_shared": v.is_shared,
                "sort_order": v.sort_order,
            }
            for v in view_rows
        ]

        # --- Recording-schedule templates (motion / retention config) ---
        tmpl_rows = (
            (
                await session.execute(
                    select(RecordingScheduleTemplate).where(
                        RecordingScheduleTemplate.organization_id == organization_id,
                        RecordingScheduleTemplate.deleted_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        tmpl_data = [
            {
                "id": str(t.id),
                "organization_id": str(t.organization_id),
                "name": t.name,
                "description": t.description,
                "is_builtin": t.is_builtin,
                "schedule": t.schedule or {},
            }
            for t in tmpl_rows
        ]

        secrets = VaultSecrets()
        if include_secrets:
            # The password column, and encrypted values inside settings (a camera's LPR
            # API key): opened into the sealed payload, encrypted again under the
            # target's key at restore.
            for rec, n in zip(nvr_data, nvr_rows, strict=True):
                secrets.columns(rec, {"password_encrypted": n.password_encrypted}, "nvrs")
                secrets.settings(rec, ("settings",), "nvrs")
            for rec, c in zip(cam_data, cam_rows, strict=True):
                secrets.columns(rec, {"password_encrypted": c.password_encrypted}, "cameras")
                secrets.settings(rec, ("settings",), "cameras")
        elif options.get("for_undo"):
            add_login_fingerprints(nvr_data, nvr_rows, _NVR_LOGINS, _NVR_REDACTED)
            add_login_fingerprints(cam_data, cam_rows, _CAMERA_LOGINS, _CAMERA_REDACTED)
        without_address = sum(any(f not in rec for f in _ADDRESS_FIELDS) for rec in cam_data)

        data = {
            "nvrs": nvr_data,
            "cameras": cam_data,
            "camera_groups": grp_data,
            "camera_group_members": member_data,
            "camera_views": view_data,
            "recording_schedule_templates": tmpl_data,
        }
        counts = {k: len(v) for k, v in data.items()}

        return ContributorPayload(
            schema_version=self.schema_version,
            counts=counts,
            data=data,
            metadata={
                "captured_at": time.time(),
                "source": "cameras_contributor.collect",
                "secrets_excluded": True,
                **(
                    {"warnings": [_ADDRESS_LEFT_OUT.format(without_address)]}
                    if without_address
                    else {}
                ),
                **secrets.metadata(),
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
        from app.modules.cameras.models import (
            NVR,
            Camera,
            CameraGroup,
            CameraGroupMember,
            CameraView,
            RecordingScheduleTemplate,
        )

        start = time.monotonic()
        result = RestoreResult(
            contributor_id=self.contributor_id,
            status="dry_run_ok" if dry_run else "ok",
        )
        overwrite = options.get("overwrite_existing", False)
        include_secrets = bool(options.get("include_secrets", False))
        data = payload.data

        # Vault restore: NVR/Camera password_encrypted arrived DECRYPTED in the
        # passphrase-sealed payload — re-encrypt under THIS instance's key first.
        if include_secrets:
            from app.core.crypto import encrypt_credential, is_encrypted

            for key in ("nvrs", "cameras"):
                for rec in data.get(key, []):
                    v = rec.get("password_encrypted")
                    if isinstance(v, str) and v and not is_encrypted(v):
                        rec["password_encrypted"] = encrypt_credential(v)
                    if isinstance(rec, dict):
                        reseal_record_secrets(rec)
        else:
            # A snapshot from before 27.01 has the sealed key of a plate reader.
            without_key = dropping({"api_key_encrypted"})
            data = {**data, "cameras": [without_key(rec) for rec in data.get("cameras", [])]}

        # Valid id sets for guards (all org-scoped).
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
        org_controller_ids = {
            str(c)
            for c in (
                await session.execute(
                    select(Controller.id)
                    .join(Site, Controller.site_id == Site.id)
                    .where(Site.organization_id == organization_id)
                )
            )
            .scalars()
            .all()
        }
        # scope the CameraView.user_id allowlist to THIS org's
        # users (every other FK in this restore is org-scoped). Otherwise a
        # tampered .fsdn archive could stamp a foreign org's user UUID onto a
        # restored view, polluting the ownership/audit trail. Out-of-org IDs
        # now null out (NullableFK behavior) instead of persisting.
        valid_user_ids = {
            str(u)
            for u in (
                await session.execute(
                    select(User.id).where(User.organization_id == organization_id)
                )
            )
            .scalars()
            .all()
        }

        # Config snapshot blocks the credential column; vault restores it (re-encrypted above).
        cred_blocked: set[str] = set() if include_secrets else {"password_encrypted"}

        # --- NVRs first (Camera.nvr_id FK target) ---
        restored_nvr_ids = await restore_records(
            session,
            model_cls=NVR,
            records=data.get("nvrs", []),
            result=result,
            resource="nvrs",
            dry_run=dry_run,
            overwrite=overwrite,
            force_org=organization_id,
            reject_guards=[RejectGuard("site_id", org_site_ids, "cross-tenant")],
            nullable_fks=[NullableFK("controller_id", org_controller_ids)],
            blocked_fields=cred_blocked,
            redacted={} if include_secrets else _NVR_REDACTED,
            logins=_NVR_LOGINS,
            include_secrets=include_secrets,
        )

        # --- Cameras (channels) — nvr_id nullable → restored NVRs ---
        restored_camera_ids = await restore_records(
            session,
            model_cls=Camera,
            records=data.get("cameras", []),
            result=result,
            resource="cameras",
            dry_run=dry_run,
            overwrite=overwrite,
            force_org=organization_id,
            reject_guards=[RejectGuard("site_id", org_site_ids, "cross-tenant")],
            nullable_fks=[
                NullableFK("nvr_id", restored_nvr_ids),
                NullableFK("controller_id", org_controller_ids),
            ],
            blocked_fields=cred_blocked,
            redacted={} if include_secrets else _CAMERA_REDACTED,
            logins=_CAMERA_LOGINS,
            include_secrets=include_secrets,
            port_of={"web_port": "ip_address"},
        )

        # --- Camera groups ---
        restored_group_ids = await restore_records(
            session,
            model_cls=CameraGroup,
            records=data.get("camera_groups", []),
            result=result,
            resource="camera_groups",
            dry_run=dry_run,
            overwrite=overwrite,
            force_org=organization_id,
        )

        # --- Group members (FK group_id + camera_id both must exist) ---
        # Only actually accepted parent identities may authorize membership.
        await restore_records(
            session,
            model_cls=CameraGroupMember,
            records=data.get("camera_group_members", []),
            result=result,
            resource="camera_group_members",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[
                RejectGuard("group_id", restored_group_ids, "orphan"),
                RejectGuard("camera_id", restored_camera_ids, "orphan"),
            ],
        )

        # --- Camera views (user_id nullable → valid users) ---
        await restore_records(
            session,
            model_cls=CameraView,
            records=data.get("camera_views", []),
            result=result,
            resource="camera_views",
            dry_run=dry_run,
            overwrite=overwrite,
            force_org=organization_id,
            nullable_fks=[NullableFK("user_id", valid_user_ids)],
            redacted={"filters": _redact},  # redacted in a vault too
        )

        # --- Recording-schedule templates ---
        await restore_records(
            session,
            model_cls=RecordingScheduleTemplate,
            records=data.get("recording_schedule_templates", []),
            result=result,
            resource="recording_schedule_templates",
            dry_run=dry_run,
            overwrite=overwrite,
            force_org=organization_id,
        )

        if not dry_run:
            await session.flush()
        result.duration_sec = time.monotonic() - start
        return result


__all__ = ["CamerasBackupContributor"]
