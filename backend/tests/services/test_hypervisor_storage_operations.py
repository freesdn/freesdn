# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Real PostgreSQL claims and files with native HTTP contracts; no hardware writes."""

import asyncio
import hashlib
import io
import os
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException, UploadFile
from sqlalchemy import text

from app.core import transaction_keepalive
from app.core.config import settings
from app.modules.hypervisor.schemas import StorageOperationRequest, StorageReviewRequest
from app.services import hypervisor_storage_operations as storage
from app.services import hypervisor_upload_blobs as blobs
from app.services import proxmox_task_tracking as tracking
from app.services.adapter_staging import AdapterStagingService
from tests.adapters.test_proxmox_write_outcomes import connected
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows

DELETE_UPID = "UPID:pve1:00001234:00ABCDEF:00000000:imgdel:local:root@pam!audit:"
UPLOAD_UPID = "UPID:pve1:00001234:00ABCDEF:00000000:imgcopy::root@pam!audit:"
PAYLOAD = b"fixture ISO bytes"


@pytest.fixture
async def system(power, monkeypatch, tmp_path):
    c = power
    monkeypatch.setattr(settings, "PROXMOX_UPLOAD_DIR", str(tmp_path))
    c.state = SimpleNamespace(
        config={
            "storage": "local",
            "type": "dir",
            "path": "/var/lib/vz",
            "content": "iso,vztmpl,backup",
        },
        status={"active": 1, "enabled": 1, "avail": 1000000},
        permissions={
            "/storage/local": {
                "Datastore.Audit": 1,
                "Datastore.Allocate": 1,
                "Datastore.AllocateTemplate": 1,
            },
            "/": {"VM.Audit": 1},
        },
        content=[{"volid": "local:iso/old.iso", "format": "iso", "size": 1024}],
        guests=[],
        configs={"digest": "a" * 40},
        snapshots=[],
        writes=[],
        mode="accepted",
        exitstatus="OK",
        unavailable=None,
        bad_task=False,
        upid=None,
        entered=asyncio.Event(),
        release=asyncio.Event(),
    )

    async def dispatch(request):
        s = c.state
        c.calls.append((request.method, request.url.path))
        path = request.url.path
        if request.method != "GET":
            s.writes.append(request)
            s.entered.set()
            if s.mode == "wait":
                await s.release.wait()
            if s.mode == "timeout":
                raise httpx.ReadTimeout("private diagnostic", request=request)
            if s.mode == "reject":
                return httpx.Response(403, json={"errors": {"secret": "private diagnostic"}})
            if s.mode == "bad_ack":
                return httpx.Response(200, json={"data": None})
            upload = request.method == "POST"
            s.upid = UPLOAD_UPID if upload else DELETE_UPID
            if s.bad_task:
                s.upid = s.upid.replace("pve1", "other")
            if s.mode != "unchanged":
                s.content.append(
                    {"volid": "local:iso/new.iso", "format": "iso", "size": len(PAYLOAD)}
                ) if upload else s.content.clear()
            return httpx.Response(200, json={"data": s.upid})
        if path == s.unavailable:
            return httpx.Response(403, json={"errors": {"secret": "private diagnostic"}})
        if "/tasks/" in path:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "upid": s.upid,
                        "node": "pve1",
                        "status": "stopped",
                        "exitstatus": s.exitstatus,
                    }
                },
            )
        if path.endswith("/config") and "/qemu/" in path:
            return httpx.Response(200, json={"data": s.configs})
        if path.endswith("/snapshot"):
            return httpx.Response(200, json={"data": s.snapshots})
        values = {
            "/cluster/status": [{"type": "node", "name": "pve1", "local": 1, "online": 1}],
            "/storage/local": s.config,
            "/nodes/pve1/storage/local/status": s.status,
            "/nodes/pve1/storage/local/content": s.content,
            "/access/permissions": {
                request.url.params["path"]: s.permissions[request.url.params["path"]]
            }
            if request.url.params.get("path") in s.permissions
            else {},
            "/cluster/resources": s.guests,
        }
        assert path in values, path
        return httpx.Response(200, json={"data": values[path]})

    async def builder(_):
        return connected(dispatch)[0]

    c.builder = builder
    monkeypatch.setattr(storage, "build_proxmox_adapter", builder)
    monkeypatch.setattr(tracking, "build_proxmox_adapter", builder)
    yield c


def options(action="delete", **extra):
    return StorageReviewRequest(
        action=action,
        **(
            {"volume": "local:iso/old.iso"}
            if action == "delete"
            else {"filename": "new.iso", "content": "iso", "size": len(PAYLOAD)}
        ),
        **extra,
    )


async def reviewed(c, action="delete"):
    body = options(action)
    async with c.sessions() as db:
        review = await storage.HypervisorStorageOperationService(db, c.user).review(
            c.controller, "pve1", "local", body
        )
    return StorageOperationRequest(
        **body.model_dump(),
        expected_digest=review["expected_digest"],
        request_id=c.request,
        force=True,
        confirmed=True,
    )


async def submit(c, body, data=PAYLOAD):
    async with c.sessions() as db:
        return await storage.HypervisorStorageOperationService(db, c.user).submit(
            c.controller,
            "pve1",
            "local",
            body,
            UploadFile(filename=body.filename, file=io.BytesIO(data))
            if body.action == "upload"
            else None,
        )


@pytest.mark.parametrize("action", storage.ACTIONS)
async def test_replay_and_independent_readback(system, action):
    c = system
    body = await reviewed(c, action)
    receipt = await submit(c, body)
    assert receipt.status == "applied" and receipt.provider_task.status == "pending"
    assert (await submit(c, body)).change_id == receipt.change_id
    assert len(c.state.writes) == 1 and len(await rows(c)) == 1
    if action == "upload":
        wire = c.state.writes[0].content
        assert (
            hashlib.sha256(PAYLOAD).hexdigest().encode() in wire
            and b"sha256" in wire
            and PAYLOAD in wire
        )
        assert not list(blobs._root().glob("*.blob"))
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["status"] == "succeeded"
    assert len(c.state.writes) == 1


@pytest.mark.parametrize("action", storage.ACTIONS)
@pytest.mark.parametrize(
    "mode,expected",
    [
        ("timeout", "reconciliation_required"),
        ("bad_ack", "reconciliation_required"),
        ("reject", "failed"),
    ],
)
async def test_uncertain_and_rejected_writes_never_replay(system, action, mode, expected):
    c = system
    body = await reviewed(c, action)
    c.state.mode = mode
    result = await submit(c, body)
    assert result.status == expected
    assert (await submit(c, body)).change_id == result.change_id and len(c.state.writes) == 1
    assert "private diagnostic" not in result.model_dump_json()


@pytest.mark.parametrize("action", storage.ACTIONS)
@pytest.mark.parametrize(
    "fault",
    ["unchanged", "failed_task", "bad_task", "changed_storage", "missing_inventory", "wrong_size"],
)
async def test_no_false_completion(system, action, fault):
    c = system
    body = await reviewed(c, action)
    if fault == "unchanged":
        c.state.mode = "unchanged"
    if fault == "bad_task":
        c.state.bad_task = True
    result = await submit(c, body)
    if fault == "failed_task":
        c.state.exitstatus = "ERROR: private diagnostic"
    if fault == "changed_storage":
        c.state.config["path"] = "/different"
    if fault == "missing_inventory":
        c.state.content = None
    if fault == "wrong_size":
        c.state.content = [{"volid": body.volume or "local:iso/new.iso", "size": 999}]
    await tracking.poll_due_tasks()
    saved = (await rows(c))[0]
    assert saved.status == "reconciliation_required" or saved.provider_task["status"] == "unknown"
    assert len(c.state.writes) == 1
    assert result.change_id == saved.id


@pytest.mark.parametrize(
    "fault",
    [
        "path",
        "protected",
        "size",
        "content",
        "duplicate",
        "unavailable",
        "permission",
        "inactive",
        "reference",
        "content_types",
        "nodes",
    ],
)
async def test_stale_review_or_unavailable_state_refuses_dispatch(system, fault):
    c = system
    c.state.config["nodes"] = "pve1,pve2"
    body = await reviewed(c)
    if fault == "path":
        c.state.config["path"] = "/elsewhere"
    if fault == "content_types":
        c.state.config["content"] = "iso,backup"
    if fault == "nodes":
        c.state.config["nodes"] = "pve1,pve2,pve3"
    if fault == "protected":
        c.state.content[0]["protected"] = 1
    if fault == "size":
        c.state.content[0]["size"] = 2048
    if fault == "content":
        c.state.content = {}
    if fault == "duplicate":
        c.state.content *= 2
    if fault == "unavailable":
        c.state.unavailable = "/storage/local"
    if fault == "permission":
        c.state.permissions = {}
    if fault == "inactive":
        c.state.status["active"] = 0
    if fault == "reference":
        c.state.guests = [{"vmid": 101, "node": "pve1", "type": "qemu"}]
        c.state.configs["ide2"] = "local:iso/old.iso,media=cdrom"
    with pytest.raises(HTTPException):
        await submit(c, body)
    assert not c.state.writes


@pytest.mark.parametrize(
    "volume",
    [
        "other:iso/x.iso",
        "local-lvm:vm-100-disk-0",
        "local:iso/../x.iso",
        "local:iso//x.iso",
        "local:iso/x.iso?delete=1",
        "local:rootdir/subvol-100-disk-0",
    ],
)
async def test_invalid_or_guest_disk_target_never_reads(system, volume):
    c = system
    async with c.sessions() as db:
        with pytest.raises(HTTPException):
            await storage.HypervisorStorageOperationService(db, c.user).review(
                c.controller, "pve1", "local", StorageReviewRequest(action="delete", volume=volume)
            )
    assert not c.calls


@pytest.mark.parametrize(
    "filename", ["../x.iso", "foo..iso", "x.ISO", "x.img", "file name.iso", "x.iso\n", "a.tar.gz"]
)
async def test_upload_filename_policy(system, filename):
    c = system
    async with c.sessions() as db:
        with pytest.raises(HTTPException):
            await storage.HypervisorStorageOperationService(db, c.user).review(
                c.controller,
                "pve1",
                "local",
                StorageReviewRequest(action="upload", filename=filename, size=12),
            )
    assert not c.calls


async def test_upload_never_overwrites_existing_file(system):
    c = system
    c.state.content.append({"volid": "local:iso/new.iso", "size": 1, "format": "iso"})
    with pytest.raises(HTTPException, match="overwrite"):
        await reviewed(c, "upload")
    assert not c.state.writes


@pytest.mark.parametrize("data", [b"", b"x" * (len(PAYLOAD) + 1)])
async def test_upload_size_mismatch_leaves_no_source_or_write(system, data):
    c = system
    body = await reviewed(c, "upload")
    with pytest.raises(HTTPException):
        await submit(c, body, data)
    assert not c.state.writes and not list(blobs._root().iterdir())


async def test_replay_different_bytes_conflicts(system):
    c = system
    body = await reviewed(c, "upload")
    await submit(c, body)
    with pytest.raises(HTTPException) as error:
        await submit(c, body, b"x" * len(PAYLOAD))
    assert error.value.status_code == 409 and len(c.state.writes) == 1


async def test_an_upload_over_the_pending_limit_leaves_no_file(system, monkeypatch):
    """E918: refused after its file was stored, with no change to name it: it stayed for good."""
    c = system
    body = await reviewed(c, "upload")
    monkeypatch.setattr("app.services.adapter_staging._MAX_PENDING_PER_ORG", 0)
    with pytest.raises(HTTPException) as refused:
        await submit(c, body)
    assert refused.value.status_code == 429
    assert await rows(c) == [] and not c.state.writes
    assert list(blobs._root().iterdir()) == []


async def _waiting_upload(c, body):
    """The file of an upload whose change is saved and waits, as after a stop before the send."""
    from app.models.staging import AdapterPendingChange

    c.state.mode = "timeout"
    await submit(c, body)
    (row,) = await rows(c)
    async with c.sessions() as db:
        saved = await db.get(AdapterPendingChange, row.id)
        saved.status = "pending"
        await db.commit()
    source = UploadFile(filename=body.filename, file=io.BytesIO(PAYLOAD))
    return blobs._path(row.id, await blobs.spool(source, row.id, body.size))


async def test_a_refused_upload_leaves_the_file_of_the_saved_change(system):
    """E918: a ``request_id`` used again for another file. Only that file goes."""
    c = system
    body = await reviewed(c, "upload")
    kept = await _waiting_upload(c, body)

    with pytest.raises(HTTPException) as refused:
        await submit(c, body, b"x" * len(PAYLOAD))
    assert refused.value.status_code == 409
    assert list(blobs._root().iterdir()) == [kept]
    assert kept.read_bytes() == PAYLOAD


async def test_a_refused_repeat_with_the_same_file_keeps_it(system):
    """E918: the waiting change names this very file."""
    c = system
    body = await reviewed(c, "upload")
    kept = await _waiting_upload(c, body)

    with pytest.raises(HTTPException) as refused:
        await submit(c, body.model_copy(update={"filename": "another.iso"}))
    assert refused.value.status_code == 409
    assert list(blobs._root().iterdir()) == [kept]


@pytest.mark.parametrize("attack", ["symlink", "hardlink", "changed", "mode", "missing"])
async def test_changed_source_never_uploads(system, attack, tmp_path):
    c = system
    identifier = uuid4()
    checksum = await blobs.spool(
        UploadFile(filename="new.iso", file=io.BytesIO(PAYLOAD)), identifier, len(PAYLOAD)
    )
    path = blobs._path(identifier, checksum)
    if attack == "symlink":
        path.unlink()
        path.symlink_to(tmp_path / "outside")
    if attack == "hardlink":
        import os

        os.link(path, tmp_path / "another")
    if attack == "changed":
        path.write_bytes(b"x" * len(PAYLOAD))
    if attack == "mode":
        path.chmod(0o644)
    if attack == "missing":
        path.unlink()
    with pytest.raises(HTTPException):
        blobs.open_verified(identifier, checksum, len(PAYLOAD))
    assert not c.state.writes


@pytest.mark.parametrize("action", storage.ACTIONS)
async def test_read_only_and_confirmation_before_device_reads(system, action):
    c = system
    body = await reviewed(c, action)
    c.calls.clear()
    with pytest.raises(HTTPException):
        await submit(c, body.model_copy(update={"force": False}))
    with pytest.raises(HTTPException):
        await submit(c, body.model_copy(update={"confirmed": False}))
    assert not c.calls


async def test_legacy_staging_cannot_persist_server_file_path(system):
    from app.services.adapter_staging import AdapterStagingService

    c = system
    async with c.sessions() as db:
        with pytest.raises(HTTPException):
            await AdapterStagingService(db).stage_change(
                organization_id=c.org,
                controller_id=c.controller,
                site_id=c.site,
                feature="proxmox.storage.upload",
                operation="create",
                payload={
                    "node": "pve1",
                    "storage": "local",
                    "filename": "new.iso",
                    "content_type": "iso",
                    "file_path": "/etc/passwd",
                },
                actor_id=c.user.id,
            )
    assert not await rows(c) and not c.calls


@pytest.mark.parametrize("action", storage.ACTIONS)
async def test_concurrent_request_claim_dispatches_once(system, action):
    c = system
    body = await reviewed(c, action)
    c.state.mode = "wait"
    first = asyncio.create_task(submit(c, body))
    await asyncio.wait_for(c.state.entered.wait(), 5)
    second = asyncio.create_task(submit(c, body))
    await asyncio.sleep(0.05)
    c.state.release.set()
    results = await asyncio.gather(first, second)
    assert results[0].change_id == results[1].change_id
    assert len(c.state.writes) == 1


@pytest.mark.parametrize("action", storage.ACTIONS)
async def test_cancelled_dispatch_is_never_replayed(system, action):
    c = system
    body = await reviewed(c, action)
    c.state.mode = "wait"
    task = asyncio.create_task(submit(c, body))
    await asyncio.wait_for(c.state.entered.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    again = await submit(c, body)
    assert again.status in {"applying", "reconciliation_required"}
    assert len(c.state.writes) == 1


@pytest.mark.parametrize("field", ["filename", "expected_digest", "size", "request_id"])
async def test_frozen_request_rejects_changed_identity(system, field):
    c = system
    body = await reviewed(c, "upload")
    await submit(c, body)
    values = {
        "filename": "another.iso",
        "expected_digest": "b" * 64,
        "size": len(PAYLOAD) - 1,
        "request_id": uuid4(),
    }
    with pytest.raises(HTTPException):
        await submit(c, body.model_copy(update={field: values[field]}))
    assert len(c.state.writes) == 1


async def test_pending_blob_survives_service_restart_and_generic_apply(system):
    from uuid import uuid5

    from app.services.adapter_proxmox_storage import GatewayProxmoxStorageService
    from app.services.adapter_staging import AdapterStagingService
    from app.services.hypervisor_operations import _REQUEST_NAMESPACE

    c = system
    body = await reviewed(c, "upload")
    identifier = uuid5(_REQUEST_NAMESPACE, f"{c.org}:{c.user.id}:{body.request_id}")
    checksum = await blobs.spool(
        UploadFile(filename=body.filename, file=io.BytesIO(PAYLOAD)), identifier, body.size
    )
    async with c.sessions() as db:
        service = storage.HypervisorStorageOperationService(db, c.user)
        review = await service.review(c.controller, "pve1", "local", body)
        plan = {
            "storage_version": 1,
            "node": "pve1",
            "storage": "local",
            "options": body.model_dump(exclude=storage.CONTROL),
            "expected_digest": body.expected_digest,
            "baseline": review["snapshot"],
            "checksum": checksum,
        }
        change = await service.ops._record(
            c.controller,
            body.request_id,
            storage.ACTIONS["upload"][0],
            "create",
            storage._digest({"node": "pve1", "storage": "local", "volume": "local:iso/new.iso"}),
            plan,
        )
        identifier = change.id
    async with c.sessions() as db:
        domain = GatewayProxmoxStorageService(db)
        change = await AdapterStagingService(db).apply_change(
            identifier,
            force=True,
            confirmed=True,
            actor_id=c.user.id,
            applier=domain.build_applier(None),
        )
        assert change.status == "applied"
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["status"] == "succeeded"
    assert len(c.state.writes) == 1


async def test_stale_review_rechecked_after_durable_claim(system, monkeypatch):
    from app.services.hypervisor_operations import HypervisorOperationService

    c = system
    body = await reviewed(c)
    original = HypervisorOperationService._record

    async def changed(self, *args, **kwargs):
        record = await original(self, *args, **kwargs)
        c.state.config["path"] = "/different"
        return record

    monkeypatch.setattr(HypervisorOperationService, "_record", changed)
    result = await submit(c, body)
    assert result.status == "failed" and not c.state.writes


@pytest.mark.parametrize("inactive", ["controller", "site"])
async def test_inactive_ownership_after_claim_uses_no_credentials(system, monkeypatch, inactive):
    from app.models.core import Controller, Site
    from app.services.hypervisor_operations import HypervisorOperationService

    c = system
    body = await reviewed(c)
    original = HypervisorOperationService._record

    async def changed(self, *args, **kwargs):
        record = await original(self, *args, **kwargs)
        row = await self.db.get(
            Controller if inactive == "controller" else Site,
            c.controller if inactive == "controller" else c.site,
        )
        row.is_active = False
        await self.db.commit()
        c.calls.clear()
        return record

    monkeypatch.setattr(HypervisorOperationService, "_record", changed)
    result = await submit(c, body)
    assert result.status == "failed" and not c.calls


async def test_native_backup_task_owner_is_accepted_only_for_reviewed_owner(system):
    c = system
    body = await reviewed(c)
    await submit(c, body)
    plan = (await rows(c))[0].payload
    plan["baseline"]["owner"] = 101
    assert storage.matches_task(DELETE_UPID.replace(":local:", ":101@local:"), plan)
    assert not storage.matches_task(DELETE_UPID.replace(":local:", ":102@local:"), plan)


async def test_upload_task_runs_at_connected_endpoint_not_destination(system):
    c = system
    body = await reviewed(c, "upload")
    await submit(c, body)
    plan = (await rows(c))[0].payload
    plan["node"] = "destination"
    assert storage.matches_task(UPLOAD_UPID, plan)
    assert not storage.matches_task(UPLOAD_UPID.replace("pve1", "destination"), plan)


async def test_http_multipart_contract_keeps_content_task_and_receipt(system):
    from fastapi import FastAPI

    from app.core.dependencies import get_current_active_user
    from app.core.middleware import setup_exception_handlers
    from app.modules.hypervisor import api

    c = system
    body = await reviewed(c, "upload")
    app = FastAPI()
    app.include_router(api.router, prefix="/hypervisor")
    setup_exception_handlers(app)

    async def db():
        async with c.sessions() as session:
            yield session

    app.dependency_overrides[api.get_db] = db
    app.dependency_overrides[get_current_active_user] = lambda: c.user
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.post(
            f"/hypervisor/controllers/{c.controller}/nodes/pve1/storage/local/upload",
            data={
                k: str(v).lower() if isinstance(v, bool) else str(v)
                for k, v in body.model_dump().items()
                if k not in {"action", "filename", "volume"}
            },
            files={"file": ("new.iso", PAYLOAD, "application/octet-stream")},
        )
        assert response.status_code == 202, response.text
        assert response.json()["provider_task"]["id"] == UPLOAD_UPID
        assert response.json()["checksum"] == hashlib.sha256(PAYLOAD).hexdigest()
        legacy = await client.post(
            f"/hypervisor/controllers/{c.controller}/nodes/pve1/storage/local/upload",
            files={"file": ("new.iso", PAYLOAD)},
        )
        assert legacy.status_code == 422
    assert len(c.state.writes) == 1


@pytest.mark.parametrize("action", ["delete", "upload"])
@pytest.mark.parametrize("flag", [0, False, "0"])
async def test_exact_storage_nonpropagating_grants_allow_reviewed_write(system, action, flag):
    c = system
    c.state.permissions["/storage/local"] = dict.fromkeys(
        c.state.permissions["/storage/local"], flag
    )
    receipt = await submit(c, await reviewed(c, action))
    assert receipt.status == "applied" and len(c.state.writes) == 1
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["status"] == "succeeded"


@pytest.mark.parametrize("flag", [0, False, "0", 1.0, "true", None])
async def test_iso_delete_still_requires_propagating_fleet_visibility(system, flag):
    c = system
    c.state.permissions["/"]["VM.Audit"] = flag
    with pytest.raises(HTTPException):
        await reviewed(c)
    assert not c.state.writes and not await rows(c)


@pytest.mark.parametrize("action", ["delete", "upload"])
@pytest.mark.parametrize("revoke_audit", [True, False])
async def test_nonpropagating_storage_grant_revoked_after_review_blocks_write(
    system, action, revoke_audit
):
    c = system
    c.state.permissions["/storage/local"] = dict.fromkeys(c.state.permissions["/storage/local"], 0)
    body = await reviewed(c, action)
    privilege = (
        "Datastore.Audit"
        if revoke_audit
        else ("Datastore.Allocate" if action == "delete" else "Datastore.AllocateTemplate")
    )
    c.state.permissions["/storage/local"].pop(privilege)
    with pytest.raises(HTTPException) as exc:
        await submit(c, body)
    assert exc.value.status_code == 403
    assert not c.state.writes and not await rows(c)


async def test_iso_fleet_visibility_revoked_after_review_blocks_delete(system):
    c = system
    body = await reviewed(c)
    c.state.permissions["/"]["VM.Audit"] = 0
    with pytest.raises(HTTPException) as exc:
        await submit(c, body)
    assert exc.value.status_code == 403
    assert not c.state.writes and not await rows(c)


async def test_upload_does_not_require_guest_inventory_visibility(system):
    c = system
    c.state.permissions["/"] = {}
    assert (await submit(c, await reviewed(c, "upload"))).status == "applied"
    assert len(c.state.writes) == 1


@pytest.mark.parametrize("action", ["delete", "upload"])
async def test_storage_grant_revoked_after_claim_is_checked_before_dispatch(
    system, monkeypatch, action
):
    from app.services.hypervisor_operations import HypervisorOperationService

    c = system
    c.state.permissions["/storage/local"] = dict.fromkeys(c.state.permissions["/storage/local"], 0)
    body = await reviewed(c, action)
    original = HypervisorOperationService._record

    async def revoke(self, *args, **kwargs):
        change = await original(self, *args, **kwargs)
        c.state.permissions["/storage/local"].pop("Datastore.Audit")
        return change

    monkeypatch.setattr(HypervisorOperationService, "_record", revoke)
    receipt = await submit(c, body)
    assert receipt.status == "failed" and not c.state.writes
    assert len(await rows(c)) == 1


@pytest.mark.parametrize("action", storage.ACTIONS)
async def test_storage_listed_in_another_order_is_the_same_storage(system, action):
    """Proxmox lists a storage's content types and nodes in a different order on each read
    (lab PVE 9.3.1: "vztmpl,import,backup,iso", then "import,iso,backup,vztmpl"). Each
    reviewed deletion of a backup on the lab's `local` was refused as changed since its
    review (2026-12-08); the readback would have left the change unverified too."""
    c = system
    c.state.config["nodes"] = "pve1,pve2"
    body = await reviewed(c, action)
    c.state.config["content"] = "backup,vztmpl,iso"
    c.state.config["nodes"] = "pve2,pve1"
    receipt = await submit(c, body)
    assert receipt.status == "applied" and len(c.state.writes) == 1
    c.state.config["content"] = "vztmpl,backup,iso"
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["status"] == "succeeded"


# Tracked High G20-1 (release gate 20): an apply sending a large file holds its
# transactions and stays ``applying`` for minutes.

# Only the transactions this test began: a connection another test of the same CI part
# left idle in a transaction is in the same database (CI 0c8da6f57: one idle 928 s).
_IDLE_IN_TRANSACTION = text(
    "SELECT count(*), max(extract(epoch FROM now() - state_change)) FROM pg_stat_activity "
    "WHERE datname = current_database() AND state = 'idle in transaction' "
    "AND pid <> pg_backend_pid() AND xact_start >= :since"
)


async def test_a_long_upload_keeps_its_transactions_from_sitting_idle(system, monkeypatch):
    """PgBouncer closes a client idle inside a transaction for five minutes; the time it
    counts is the time since the transaction's last query (``state_change``)."""
    c = system
    monkeypatch.setattr(transaction_keepalive, "KEEPALIVE_SECONDS", 0.2)
    body = await reviewed(c, "upload")
    async with c.sessions() as db:
        since = (await db.execute(text("SELECT clock_timestamp()"))).scalar_one()
    c.state.mode = "wait"
    sent = asyncio.create_task(submit(c, body))
    try:
        await asyncio.wait_for(c.state.entered.wait(), 10)
        await asyncio.sleep(1.5)
        async with c.sessions() as db:
            held, idle = (await db.execute(_IDLE_IN_TRANSACTION, {"since": since})).one()
    finally:
        c.state.release.set()
        await sent
    assert held >= 1
    assert idle < 1.0


async def test_a_long_upload_is_not_taken_over_by_the_stale_apply_sweep(system):
    c = system
    body = await reviewed(c, "upload")
    c.state.mode = "wait"
    sent = asyncio.create_task(submit(c, body))
    try:
        await asyncio.wait_for(c.state.entered.wait(), 10)
        (row,) = await rows(c)
        async with c.sessions() as db:
            stale = await db.get(type(row), row.id)
            stale.updated_at = datetime.now(UTC) - timedelta(minutes=10)
            await asyncio.wait_for(db.commit(), 10)
            moved = await asyncio.wait_for(AdapterStagingService(db)._recover_stale_applying(), 10)
    finally:
        c.state.release.set()
        receipt = await sent
    assert moved == 0
    assert receipt.status != "reconciliation_required"
    assert (await rows(c))[0].status != "reconciliation_required"


@pytest.mark.parametrize(
    "action,minutes,moved",
    [("upload", 10, 0), ("upload", 3 * 60, 1), ("delete", 10, 1)],
)
async def test_a_stopped_apply_is_reconciled_after_its_own_time(system, action, minutes, moved):
    """A stopped upload is still taken over, later; anything else after five minutes."""
    c = system
    body = await reviewed(c, action)
    c.state.mode = "wait"
    task = asyncio.create_task(submit(c, body))
    await asyncio.wait_for(c.state.entered.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    (row,) = await rows(c)
    assert row.status == "applying"
    async with c.sessions() as db:
        stale = await db.get(type(row), row.id)
        stale.updated_at = datetime.now(UTC) - timedelta(minutes=minutes)
        await db.commit()
        assert await AdapterStagingService(db)._recover_stale_applying() == moved


PBS_ARCHIVE = "local:backup/vm/101/2026-09-16T03:04:05Z"


async def test_a_backup_server_archive_can_be_deleted(system, monkeypatch):
    """E145: its name ends in a time with colons, which the review refused with 400."""
    c = system
    c.state.config = {
        "storage": "local",
        "type": "pbs",
        "server": "192.0.2.9",
        "datastore": "main",
        "content": "backup",
    }
    c.state.content = [
        {"volid": PBS_ARCHIVE, "format": "pbs-vm", "size": 1024, "vmid": 101, "content": "backup"}
    ]
    monkeypatch.setitem(globals(), "DELETE_UPID", DELETE_UPID.replace(":local:", ":101@local:"))
    body = StorageReviewRequest(action="delete", volume=PBS_ARCHIVE)
    async with c.sessions() as db:
        review = await storage.HypervisorStorageOperationService(db, c.user).review(
            c.controller, "pve1", "local", body
        )
    receipt = await submit(
        c,
        StorageOperationRequest(
            **body.model_dump(),
            expected_digest=review["expected_digest"],
            request_id=c.request,
            force=True,
            confirmed=True,
        ),
    )
    assert receipt.status == "applied"
    (write,) = c.state.writes
    assert (write.method, write.url.path) == (
        "DELETE",
        f"/nodes/pve1/storage/local/content/{PBS_ARCHIVE}",
    )
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["status"] == "succeeded"


@pytest.mark.parametrize(
    "volume",
    [
        "local:backup/vm/101/2026-99-16T03:04:05Z",
        "local:backup/vm/101/2026-09-16T03:04:05Z/../x",
        "local:backup/a:b.vma",
        "local:iso/a:b.iso",
        "other:backup/vm/101/2026-09-16T03:04:05Z",
    ],
)
def test_other_names_with_a_colon_stay_refused(volume):
    """E145: only the backup server's own archive name may hold colons."""
    with pytest.raises(HTTPException) as refused:
        storage.target("pve1", "local", {"action": "delete", "volume": volume})
    assert refused.value.status_code == 400


async def test_files_no_change_names_go_after_a_day(system):
    """E1430: the database failed once the file was complete, or the worker stopped: up to
    4 GiB stayed on the volume until a person removed it."""
    c = system
    body = await reviewed(c, "upload")
    named = await _waiting_upload(c, body)
    root = blobs._root()
    unnamed = root / f"{uuid4().hex}-{'a' * 64}.blob"
    fresh = root / f"{uuid4().hex}-{'b' * 64}.blob"
    half = root / "incoming-left"
    for path in (unnamed, fresh, half):
        path.write_bytes(b"x")
    long_ago = time.time() - blobs.ABANDONED_SECONDS - 60
    for path in (named, unnamed, half):
        os.utime(path, (long_ago, long_ago))

    async with c.sessions() as db:
        await storage.HypervisorStorageOperationService(db, c.user)._remove_unnamed_sources()

    assert set(root.iterdir()) == {named, fresh}


async def test_an_upload_removes_them(system, monkeypatch):
    c = system
    body = await reviewed(c, "upload")
    left = blobs._root() / f"{uuid4().hex}-{'a' * 64}.blob"
    left.write_bytes(b"x")
    os.utime(left, (0, 0))
    await submit(c, body)
    assert not left.exists() and len(c.state.writes) == 1
