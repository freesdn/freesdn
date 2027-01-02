# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN — Gateway TrueNAS Storage service (staged blob writes).

Read-and-stage for the Fabric ``storage.store_blob`` operation: writing a blob
(a camera snapshot, a log batch) into a ZFS dataset on a TrueNAS appliance.

Production-safety contract (identical to the Proxmox/MikroTik services):

- The TrueNAS adapter is read-only by default; the write method refuses unless
  ``force=True``.
- A Fabric write is STAGED in ``adapter_pending_changes`` by the executor — it
  is never applied inline.
- Apply runs through the shared dispatcher (``adapter_omada_vpn.apply_change``)
  behind the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``); only
  then is ``build_applier`` invoked and ``force=True`` passed to the adapter.

The blob bytes do NOT live in the staged row. The executor copies them to the
durable artifact store and stamps a small reference (``durable_token`` +
``sha256`` + ``size``) into ``payload["_artifact"]``; this applier reads them
back and re-verifies the sha256 before uploading.

Supported features::

    storage.store_blob   create   → TrueNASAdapter.upload_file
    storage.pool         create   → TrueNASAdapter.create_pool (unused disks only)
"""

from __future__ import annotations

import contextlib
import re
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.constants import POOL_LAYOUT_MIN_DISKS
from app.core.device_address import reached_address
from app.core.url_secrets import exception_text, reply_text
from app.models.core import Controller
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_preflight_common import payload_flag

_APPLY: dict[tuple[str, str], str] = {
    ("storage.store_blob", "create"): "upload_file",
    # Management writes. Every one is a CONFIGURATION change to the appliance,
    # so it belongs behind the same dual gate as any device mutation -- unlike
    # the backup data plane, which puts files in a dataset the operator has
    # already nominated and does not alter what the appliance is.
    ("storage.dataset", "create"): "create_dataset",
    ("storage.snapshot", "create"): "create_snapshot",
    ("storage.snapshot", "delete"): "delete_snapshot",
    # A scrub run is created (the chokepoint stages create/update/delete only;
    # the Storage page's ``start`` is mapped by the stage route).
    ("storage.scrub", "create"): "start_scrub",
    ("storage.pool", "create"): "create_pool",
}

# Deliberately not here: snapshot ROLLBACK and dataset DELETE. Both destroy
# data irreversibly, and "it was staged" is not sufficient design for an
# operation whose blast radius is an entire dataset. They want a per-action
# confirmation and a dry run that names what would be lost; shipping them as
# ordinary staged writes would be the wrong shape, and an operator would
# reasonably assume the review step told them more than it did.
_WITHHELD_OPERATIONS: frozenset[tuple[str, str]] = frozenset(
    {("storage.snapshot", "rollback"), ("storage.dataset", "delete")}
)


def _canonical_feature(feature: str) -> str:
    """Drop the optional vendor qualifier the stage endpoint also accepts.

    ``validate_storage_operation`` accepts BOTH ``storage.*`` and the
    vendor-qualified ``truenas.storage.*`` (its ``_PREFIXES``) and validates by
    stripping ``truenas.`` before it looks ``_APPLY`` up -- but the row persists
    carrying its ORIGINAL feature string. The applier used to look the same map
    up with that raw string, so anything staged under the alias was accepted,
    reviewed, approved and then failed apply with 400 "no applier", for every
    retry, while the bare form of the identical change worked.

    The apply dispatcher (``adapter_omada_vpn._service_for_feature``) and the
    apply permission check both already route the alias, so the alias is meant
    to work end to end; this is the one lookup that was left un-normalised.
    ``tests/services/test_adapter_apply_signature_bind.py`` pins the endpoint's
    ``_PREFIXES`` against this function so the two ends cannot drift again.
    """
    return feature.removeprefix("truenas.")


_ZFS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


def _validate_zfs_path(value: str, *, field: str, max_segments: int = 8) -> str:
    """A pool-relative dataset path like ``tank/backups/nightly``.

    Not the same grammar as a /mnt filesystem path: ZFS names have their own
    character set and no leading slash. Validated here rather than trusting the
    appliance to reject it, because a name that survives is a dataset an
    operator did not ask for.
    """
    v = (value or "").strip()
    if not v or len(v) > _MAX_PATH:
        raise HTTPException(400, detail=f"{field} is required")
    # A leading slash is REFUSED rather than stripped. Stripping looks
    # forgiving and is the opposite: the likeliest reason someone types one is
    # that they pasted the mountpoint they can see on the Storage page, and
    # "/mnt/tank/backups" quietly normalised to "mnt/tank/backups" creates a
    # dataset called mnt at the top of the pool. Say what the field wants.
    if v.startswith("/"):
        raise HTTPException(
            400,
            detail=(
                f"{field} is a pool-relative ZFS name, not a mount path: "
                f"use 'tank/backups', not {value!r}"
            ),
        )
    v = v.rstrip("/")
    segments = v.split("/")
    if len(segments) > max_segments or any(not _ZFS_NAME_RE.match(seg) for seg in segments):
        raise HTTPException(400, detail=f"{field} has an unsafe segment: {value!r}")
    return v


def _validate_snapshot_id(value: str) -> str:
    """``dataset@name`` — exactly one ``@``, both halves valid."""
    v = (value or "").strip()
    if v.count("@") != 1:
        raise HTTPException(400, detail=f"snapshot_id must be dataset@name: {value!r}")
    dataset, _, name = v.partition("@")
    _validate_zfs_path(dataset, field="snapshot dataset")
    if not _ZFS_NAME_RE.match(name):
        raise HTTPException(400, detail=f"snapshot name is unsafe: {name!r}")
    return v


_POOL_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,49}$")
_DISK_REF_RE = re.compile(r"^[A-Za-z0-9{][A-Za-z0-9{}._:-]{0,99}$")
# ZFS reserves these names and prefixes (zpool(8)); ``c`` and a digit is a
# Solaris device name; ``boot-pool`` is TrueNAS's own.
_RESERVED_POOL_PREFIXES = ("mirror", "raidz", "draid", "spare")
_RESERVED_POOL_NAMES = frozenset({"log", "boot-pool"})
_MAX_POOL_DISKS = 64


def _validate_pool_spec(payload: dict[str, Any]) -> tuple[str, str, list[str]]:
    """A new pool: ``{"name": "tank", "layout": "MIRROR", "disks": ["sdb", "SER123"]}``.

    One data vdev of disks in no pool, each named by device name or serial (the
    adapter matches them against the appliance's unused disks at apply and refuses
    the change if any is in use or still holds an exported pool). No encryption and
    no log, cache, special or spare vdevs: a plain pool; the rest stays in the
    TrueNAS UI. Checked when staged as well as when applied, so a reviewer never
    approves a change that cannot run.
    """
    name = str(payload.get("name") or "").strip()
    lowered = name.lower()
    if (
        not _POOL_NAME_RE.match(name)
        or lowered in _RESERVED_POOL_NAMES
        or lowered.startswith(_RESERVED_POOL_PREFIXES)
        or re.match(r"^c[0-9]", lowered)
    ):
        raise HTTPException(
            400,
            detail=(
                "pool name must start with a letter, use letters, digits and _ . : - "
                f"(at most 50), and not be a name ZFS reserves: {name!r}"
            ),
        )
    layout = str(payload.get("layout") or "").strip().upper()
    if layout not in POOL_LAYOUT_MIN_DISKS:
        raise HTTPException(
            400,
            detail=(
                f"layout must be one of {', '.join(POOL_LAYOUT_MIN_DISKS)}: "
                f"{payload.get('layout')!r}"
            ),
        )
    raw = payload.get("disks")
    if not isinstance(raw, list) or not all(isinstance(d, str) for d in raw):
        raise HTTPException(400, detail="disks must be a list of disk names or serials")
    disks = [d.strip() for d in raw]
    bad = [d for d in disks if not _DISK_REF_RE.match(d)]
    if bad:
        raise HTTPException(400, detail=f"disk name or serial is unsafe: {bad[0]!r}")
    if len(set(disks)) != len(disks):
        raise HTTPException(400, detail="a disk is named twice")
    need = POOL_LAYOUT_MIN_DISKS[layout]
    if not need <= len(disks) <= _MAX_POOL_DISKS:
        raise HTTPException(
            400,
            detail=f"{layout} takes {need} to {_MAX_POOL_DISKS} disks, got {len(disks)}",
        )
    return name, layout, disks


def validate_storage_payload(feature: str, operation: str, payload: dict[str, Any]) -> None:
    """What can be checked of a change's payload before anyone reviews it."""
    if (_canonical_feature(feature), operation) == ("storage.pool", "create"):
        _validate_pool_spec(payload or {})


# Defensive payload validation (the adapter re-validates as a backstop). Paths
# must be under /mnt with safe segments; filenames carry no separators.
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_MAX_PATH = 1024
_MAX_FILENAME = 255


def _validate_dataset_path(path: str) -> str:
    p = (path or "").strip().rstrip("/")
    if not p or len(p) > _MAX_PATH or not p.startswith("/mnt/") or ".." in p:
        raise HTTPException(400, detail=f"dataset_path must be a safe /mnt path: {path!r}")
    segments = p[len("/mnt/") :].split("/")
    if not segments or any(not _SEGMENT_RE.match(seg) for seg in segments):
        raise HTTPException(400, detail=f"dataset_path has an unsafe segment: {path!r}")
    return p


def _validate_filename(name: str) -> str:
    n = (name or "").strip()
    if (
        not n
        or len(n) > _MAX_FILENAME
        or "/" in n
        or "\\" in n
        or ".." in n
        or not _SEGMENT_RE.match(n)
    ):
        raise HTTPException(400, detail=f"invalid filename: {name!r}")
    return n


async def build_truenas_adapter(ctrl: Controller, *, login_patience: float = 0.0) -> TrueNASAdapter:
    """Build a connected TrueNASAdapter from a controller record.

    Storage builds its own adapter, mirroring ``build_proxmox_adapter``.
    ``Controller.password`` already auto-decrypts the secret from ``config``, an API key
    or a login password; the adapter tells which.
    """
    # A page's live read waits briefly for the box's turn, or is answered with
    # its last response (app/services/device_live_read.py).
    from app.core.device_slot import controller_slot_key
    from app.services.device_live_read import take_device_turn

    await take_device_turn(controller_slot_key(ctrl))
    address = reached_address("truenas", ctrl.host, ctrl.port or 443, None)
    adapter = TrueNASAdapter(
        host=address.host,
        username=ctrl.username or "",
        password=ctrl.password or "",
        port=address.port,
        verify_ssl=getattr(ctrl, "verify_ssl", True),
    )
    adapter.login_patience = login_patience
    connected = await adapter.connect()
    if not connected:
        raise HTTPException(502, detail=f"failed to connect to TrueNAS at {ctrl.host}")
    return adapter


async def _apply_management(adapter: TrueNASAdapter, change: Any, payload: dict[str, Any]) -> Any:
    """Apply one staged management write.

    ``force=True`` is passed here and only here for these features -- this
    function is reachable exclusively from ``build_applier``, which the
    staged-apply path calls after the dual gate has been satisfied.
    """
    key = (_canonical_feature(change.feature), change.operation)
    if key in _WITHHELD_OPERATIONS:
        raise HTTPException(
            400,
            detail=(
                f"{change.feature}/{change.operation} is not offered: it destroys data "
                "irreversibly and needs a confirmation flow this release does not have"
            ),
        )

    if key == ("storage.dataset", "create"):
        return await adapter.create_dataset(
            name=_validate_zfs_path(str(payload.get("name", "")), field="name"),
            comments=(str(payload["comments"]) if payload.get("comments") else None),
            force=True,
        )

    if key == ("storage.snapshot", "create"):
        return await adapter.create_snapshot(
            dataset=_validate_zfs_path(str(payload.get("dataset", "")), field="dataset"),
            name=_validate_zfs_path(str(payload.get("name", "")), field="name", max_segments=1),
            recursive=payload_flag(payload, "recursive", False),
            force=True,
        )

    if key == ("storage.snapshot", "delete"):
        return await adapter.delete_snapshot(
            snapshot_id=_validate_snapshot_id(str(payload.get("snapshot_id", ""))),
            force=True,
        )

    if key == ("storage.pool", "create"):
        name, layout, disks = _validate_pool_spec(payload)
        return await adapter.create_pool(name=name, layout=layout, disks=disks, force=True)

    if key == ("storage.scrub", "create"):
        return await adapter.start_scrub(
            pool_name=_validate_zfs_path(
                str(payload.get("pool", "")), field="pool", max_segments=1
            ),
            force=True,
        )

    raise HTTPException(
        400, detail=f"no applier for feature={change.feature!r} operation={change.operation!r}"
    )


class GatewayTrueNASStorageService(GatewayServiceBase):
    """Staged blob writes to TrueNAS datasets."""

    SUPPORTED_CONTROLLER_TYPE = "truenas"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY

    @staticmethod
    async def _get_truenas_adapter(controller: Controller) -> TrueNASAdapter:
        return await build_truenas_adapter(controller)

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that uploads the staged blob to TrueNAS."""

        async def _apply(c: Any) -> Any:
            ctrl = await self._get_controller(c.controller_id, c.organization_id)
            adapter = await self._get_truenas_adapter(ctrl)
            try:
                feature = _canonical_feature(c.feature)
                method_name = _APPLY.get((feature, c.operation))
                if method_name is None:
                    raise HTTPException(
                        400,
                        detail=f"no applier for feature={c.feature!r} operation={c.operation!r}",
                    )
                payload = c.payload or {}

                # Management writes take a different shape from the blob
                # upload and must not fall through to the artifact handling
                # below, which would reject them for carrying no blob.
                #
                # Keys on the CANONICAL ``feature``, not the raw ``c.feature``.
                # Keying on the raw string sent a blob staged under the
                # vendor-qualified alias ``truenas.storage.store_blob`` -- which
                # ``validate_storage_operation`` accepts at stage time and the apply
                # dispatcher routes here -- into ``_apply_management``, where it
                # matched none of the management keys and fell off the end with
                # 400 "no applier", forever, for every retry. Every other feature
                # normalises (``_canonical_feature`` above); this was the one branch
                # that did not, so the alias worked end to end for datasets,
                # snapshots and scrubs but was a dead end for blobs alone.
                if feature != "storage.store_blob":
                    return await _apply_management(adapter, c, payload)

                dataset_path = _validate_dataset_path(str(payload.get("dataset_path", "")))
                filename = _validate_filename(str(payload.get("filename", "")))

                art = payload.get("_artifact")
                if not isinstance(art, dict) or not art.get("durable_token"):
                    raise HTTPException(400, detail="staged change carries no blob reference")

                from app.core.fabric.durable_store import (
                    DurableArtifactError,
                    durable_store,
                )

                try:
                    blob = await durable_store.get(
                        str(art["durable_token"]),
                        c.organization_id,
                        expected_sha256=art.get("sha256"),
                    )
                except DurableArtifactError as exc:
                    raise HTTPException(
                        409, detail=reply_text(f"staged blob unavailable: {exception_text(exc)}")
                    ) from exc

                result = await adapter.upload_file(
                    dataset_path=dataset_path,
                    filename=filename,
                    blob=blob,
                    force=True,
                )
                # Best-effort cleanup: the blob is now durable on the appliance.
                with contextlib.suppress(Exception):
                    await durable_store.delete(str(art["durable_token"]), c.organization_id)
                return result
            finally:
                await adapter.disconnect()

        return _apply

    @staticmethod
    def store_path(pool_or_dataset_mountpoint: str, *, organization_id: UUID) -> str:
        """Suggested destination dir for org footage: ``<mountpoint>/freesdn/<org>``.

        Helper for callers/UX that want a conventional layout; the operation
        accepts any safe ``/mnt`` ``dataset_path`` the operator chooses.
        """
        base = pool_or_dataset_mountpoint.rstrip("/")
        return f"{base}/freesdn/{organization_id}"
