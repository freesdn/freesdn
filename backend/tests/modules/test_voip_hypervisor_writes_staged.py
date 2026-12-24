# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
VoIP and hypervisor writes made from a request go through the chokepoint.

``modules/voip/service.py`` created, updated and deleted PBX extensions and
ring groups by calling the FreePBX adapter straight from the request, a second
path beside the staged ``pbx.*`` features, and rebooted, factory-reset and
provisioned phones through the Grandstream client. ``modules/hypervisor/
service.py`` updated and regenerated a guest's cloud-init the same way. None of
them left a ledger row; a PBX write in read-only mode logged in to the PBX
before the adapter refused it.

Now: configuration writes are staged and applied in the request
(``direct.pbx.*``, ``direct.phone.sip_config``, ``direct.hypervisor.*``),
phone reboot and factory reset are audited actions, read-only mode refuses
before the device is contacted, and FreeSDN's own record changes only when the
device accepted the write. Adapters are fakes; nothing is contacted.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.adapters.freepbx.exceptions import (
    FreePBXApiError,
    FreePBXAuthError,
    FreePBXConnectionError,
)
from app.api.v1.endpoints import adapter_omada_vpn as staged_changes
from app.core.controller_reach import Operation, operation_var
from app.core.crypto import encrypt_credential
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.security_audit import AuditLogRecord
from app.models.staging import AdapterPendingChange
from app.modules.voip import api as voip_api
from app.modules.voip.models import PBX, ConfigTemplate, Extension, Phone, RingGroup
from app.modules.voip.module import _fabric_active_calls_handler
from app.modules.voip.provisioning import ProvisioningService
from app.modules.voip.schemas import (
    ExtensionCreate,
    ExtensionUpdate,
    PhoneProvisionRequest,
    RingGroupCreate,
)
from app.modules.voip.service import VoIPError, VoIPService
from tests.adapters._freepbx_fake import FakeFreePbx, client_of
from tests.adapters.test_freepbx_transport import _oauth_client


class _Device:
    """Records every call; every write answers ``box.answer``."""

    def __init__(self, box: SimpleNamespace) -> None:
        self._box = box

    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None

    async def __aenter__(self) -> _Device:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def get_config(self, keys: list[str]) -> dict[str, str]:
        """A phone's own values: none set (a fresh account has no outbound proxy)."""
        self._box.calls.append(("get_config", (keys,)))
        return {}

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)

        async def _call(*args: Any, **_kwargs: Any) -> Any:
            self._box.calls.append((name, args))
            return self._box.answer

        return _call


@pytest.fixture
def mode(monkeypatch: pytest.MonkeyPatch) -> dict[str, bool]:
    state = {"read_only": False}
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: state["read_only"])
    return state


@pytest_asyncio.fixture
async def voip(db_session, monkeypatch: pytest.MonkeyPatch):
    org = Organization(name="voip writes", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    pbx = PBX(
        site_id=site.id,
        name="pbx",
        pbx_type="freepbx",
        ip_address="192.0.2.30",
        settings={"api_username": "admin"},
        web_password_enc=encrypt_credential("web"),
    )
    db_session.add(pbx)
    await db_session.flush()
    ext = Extension(pbx_id=pbx.id, extension_number="201", display_name="Front desk")
    rg = RingGroup(pbx_id=pbx.id, group_number="600", name="Sales", members=["201"])
    phone = Phone(
        site_id=site.id,
        name="lobby",
        ip_address="192.0.2.40",
        mac_address="aa:bb:cc:00:00:40",
        status="online",
        lifecycle_state="managed",
        sip_registered=True,
        settings={},
        tags=[],
        pbx_id=pbx.id,
    )
    db_session.add_all([ext, rg, phone])
    await db_session.flush()
    phone.extension_id = ext.id
    await db_session.commit()

    box = SimpleNamespace(built=0, calls=[], answer=AdapterResult.ok({"ok": True}))

    def _adapter(_self: Any, _pbx: Any) -> _Device:
        box.built += 1
        return _Device(box)

    async def _client(_self: Any, _phone: Any) -> _Device:
        box.built += 1
        return _Device(box)

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", _adapter)
    monkeypatch.setattr(VoIPService, "_grandstream_client_for_phone", _client)
    actor = uuid4()
    monkeypatch.setattr("app.services.device_writes.request_actor_id", lambda: actor)
    return SimpleNamespace(
        svc=VoIPService(db_session, organization_id=org.id),
        org=org,
        site=site,
        pbx=pbx,
        ext=ext,
        rg=rg,
        phone=phone,
        box=box,
        actor=actor,
    )


async def _ledger(db_session) -> list[AdapterPendingChange]:
    return list(
        (
            await db_session.execute(
                select(AdapterPendingChange).where(AdapterPendingChange.feature.like("direct.%"))
            )
        ).scalars()
    )


async def _actions(db_session) -> list[AuditLogRecord]:
    return list(
        (
            await db_session.execute(
                select(AuditLogRecord).where(AuditLogRecord.action.like("device_action:%"))
            )
        ).scalars()
    )


# ── PBX extensions and ring groups ───────────────────────────────────────────


def _pbx_writes(v):
    return [
        (
            lambda: v.svc.create_pbx_extension(
                v.pbx.id, {"extension_number": "202", "display_name": "Back office"}
            ),
            "create_extension",
            "direct.pbx.extension",
            "create",
        ),
        (
            lambda: v.svc.update_pbx_extension(v.pbx.id, "201", {"display_name": "Reception"}),
            "update_extension",
            "direct.pbx.extension",
            "update",
        ),
        (
            lambda: v.svc.delete_pbx_extension(v.pbx.id, "201"),
            "delete_extension",
            "direct.pbx.extension",
            "delete",
        ),
        (
            lambda: v.svc.create_ring_group(
                {"pbx_id": v.pbx.id, "group_number": "601", "members": ["201"]}
            ),
            "create_ring_group",
            "direct.pbx.ring_group",
            "create",
        ),
        (
            lambda: v.svc.delete_ring_group(v.rg.id),
            "delete_ring_group",
            "direct.pbx.ring_group",
            "delete",
        ),
    ]


@pytest.mark.parametrize("index", range(5))
async def test_a_pbx_write_is_staged_and_applied(db_session, voip, mode, index) -> None:
    call, adapter_method, feature, operation = _pbx_writes(voip)[index]

    await call()

    assert [c[0] for c in voip.box.calls] == [adapter_method]
    (row,) = await _ledger(db_session)
    assert (row.feature, row.operation, row.status) == (feature, operation, "applied")
    assert row.organization_id == voip.org.id
    assert row.site_id == voip.site.id
    assert row.created_by == voip.actor
    assert row.payload["pbx_id"] == str(voip.pbx.id)


@pytest.mark.parametrize("index", range(5))
async def test_read_only_mode_refuses_a_pbx_write_before_the_pbx_is_contacted(
    db_session, voip, mode, index
) -> None:
    mode["read_only"] = True
    call, *_ = _pbx_writes(voip)[index]

    with pytest.raises(HTTPException) as refused:
        await call()

    assert refused.value.status_code == 403
    assert voip.box.built == 0
    assert await _ledger(db_session) == []


async def test_a_refused_extension_delete_keeps_freesdns_record(db_session, voip, mode) -> None:
    voip.box.answer = AdapterResult.fail("extension is in use by a queue")

    with pytest.raises(HTTPException, match="in use by a queue") as refused:
        await voip.svc.delete_pbx_extension(voip.pbx.id, "201")

    assert refused.value.status_code == 502
    await db_session.refresh(voip.ext)
    assert voip.ext.deleted_at is None, "the PBX kept the extension, so FreeSDN must too"
    (row,) = await _ledger(db_session)
    assert row.status == "failed"
    assert "in use by a queue" in (row.failure_reason or "")


async def test_a_refused_ring_group_delete_keeps_freesdns_record(db_session, voip, mode) -> None:
    voip.box.answer = AdapterResult.fail("no such ring group")

    with pytest.raises(VoIPError):
        await voip.svc.delete_ring_group(voip.rg.id)

    await db_session.refresh(voip.rg)
    assert voip.rg.deleted_at is None


# ── phones ───────────────────────────────────────────────────────────────────


async def test_a_phone_reboot_is_audited(db_session, voip, mode) -> None:
    voip.box.answer = True

    out = await voip.svc.reboot_phone(voip.phone.id)

    assert out["status"] == "success"
    assert [c[0] for c in voip.box.calls] == ["reboot"]
    assert await _ledger(db_session) == []
    (record,) = await _actions(db_session)
    assert record.action == "device_action:reboot"
    assert record.organization_id == voip.org.id
    assert record.new_state["parameters"]["phone_ip"] == "192.0.2.40"


async def test_a_phone_that_refuses_the_reboot_leaves_no_action_record(
    db_session, voip, mode
) -> None:
    voip.box.answer = False

    out = await voip.svc.reboot_phone(voip.phone.id)

    assert out["status"] == "failed"
    assert await _actions(db_session) == []


async def test_a_factory_reset_is_audited(db_session, voip, mode) -> None:
    voip.box.answer = True

    out = await voip.svc.factory_reset_phone(voip.phone.id)

    assert out["status"] == "success"
    (record,) = await _actions(db_session)
    assert record.action == "device_action:factory_reset"


async def test_a_sip_push_is_staged_and_the_secret_never_reaches_the_ledger(
    db_session, voip, mode
) -> None:
    voip.box.answer = True

    out = await voip.svc.push_sip_config_to_phone(voip.phone.id, sip_password="sip-secret-77")

    assert out["status"] == "success"
    # The push reads P48 first: a port there is its own old write, cleared (2026-12-09).
    (p48, (name, args)) = voip.box.calls
    assert p48 == ("get_config", (["48"],))
    assert name == "set_config" and args[0]["P34"] == "sip-secret-77"
    assert "P48" not in args[0]
    (row,) = await _ledger(db_session)
    assert row.feature == "direct.phone.sip_config"
    assert row.status == "applied"
    assert "sip-secret-77" not in str(row.payload)
    assert row.payload["P35"] == "201"


async def test_the_record_of_a_sip_push_names_its_site(db_session, voip, mode) -> None:
    """E1210: with a site chosen, the Logs page left it out: the record had no site."""
    voip.box.answer = True
    await voip.svc.push_sip_config_to_phone(voip.phone.id, sip_password="x")
    record = (
        await db_session.scalars(select(AuditLogRecord).where(AuditLogRecord.action == "provision"))
    ).one()
    assert record.resource_id == str(voip.phone.id)
    assert (record.organization_id, record.site_id) == (voip.org.id, voip.site.id)


async def test_a_sip_push_without_a_secret_sends_the_one_freepbx_made(
    db_session, voip, mode
) -> None:
    """FreePBX makes an extension's SIP secret and its API cannot set one (lab,
    2026-12-08), so without a secret given the phone gets FreePBX's, read from
    the PBX for this push only: never in the answer or the ledger."""
    made = "f" * 32
    voip.box.answer = made  # FreePBX's secret, and a truthy answer from the phone

    out = await voip.svc.push_sip_config_to_phone(voip.phone.id)

    assert out["status"] == "success" and out["secret_source"] == "pbx"
    assert made not in str(out)
    (read, p48, write) = voip.box.calls
    assert read == ("read_extension_secret", ("201",))
    assert p48 == ("get_config", (["48"],))
    assert write[0] == "set_config" and write[1][0]["P34"] == made
    (row,) = await _ledger(db_session)
    assert made not in str(row.payload)


async def test_a_sip_push_stops_when_freepbx_has_no_secret(db_session, voip, mode) -> None:
    voip.box.answer = None

    with pytest.raises(VoIPError, match="has no SIP secret for extension 201"):
        await voip.svc.push_sip_config_to_phone(voip.phone.id)

    assert [name for name, _ in voip.box.calls] == ["read_extension_secret"]
    assert await _ledger(db_session) == []


async def test_a_sip_push_that_ran_out_of_time_says_so(voip, mode, monkeypatch) -> None:
    """E191: not "FreePBX has no SIP secret", which nobody knows."""

    class _Late(_Device):
        async def read_extension_secret(self, number: str) -> str:
            raise TimeoutError

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Late(voip.box))
    with pytest.raises(VoIPError, match="took too long"):
        await voip.svc.push_sip_config_to_phone(voip.phone.id)


async def test_a_pbx_that_is_slow_to_connect_does_not_outlast_the_limit(
    voip, mode, monkeypatch
) -> None:
    """E191: the time limit began after the connect, which has its own timeouts."""

    class _Slow(_Device):
        async def connect(self) -> bool:
            await asyncio.sleep(5)
            return True

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Slow(voip.box))
    voip.box.answer = "f" * 32

    async with asyncio.timeout(3):
        found, unread = await voip.svc.read_sip_secrets(voip.pbx.id, ["201"], time_limit=0.2)

    assert found == {} and "took too long" in unread["201"]


async def test_a_dry_run_without_a_secret_checks_freepbx_has_one(db_session, voip, mode) -> None:
    voip.box.answer = "f" * 32

    out = await voip.svc.push_sip_config_to_phone(voip.phone.id, dry_run=True)

    assert out["status"] == "dry_run" and out["secret_source"] == "pbx"
    assert out["plan"]["P34"] == "********" and "f" * 32 not in str(out)
    assert [name for name, _ in voip.box.calls] == ["read_extension_secret"]
    assert await _ledger(db_session) == []


async def test_read_only_mode_refuses_phone_writes_before_the_phone_is_contacted(
    db_session, voip, mode
) -> None:
    mode["read_only"] = True
    for call in (
        lambda: voip.svc.reboot_phone(voip.phone.id),
        lambda: voip.svc.factory_reset_phone(voip.phone.id),
        lambda: voip.svc.push_sip_config_to_phone(voip.phone.id, sip_password="x"),
    ):
        with pytest.raises(VoIPError):
            await call()
    assert voip.box.built == 0
    assert await _ledger(db_session) == []
    assert await _actions(db_session) == []


# ── hypervisor cloud-init ────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def proxmox(db_session, monkeypatch: pytest.MonkeyPatch):
    from app.modules.hypervisor.service import HypervisorService

    org = Organization(name="hypervisor writes", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="pve", site_id=site.id, controller_type="proxmox", host="192.0.2.50", port=8006
    )
    db_session.add(ctrl)
    await db_session.commit()
    box = SimpleNamespace(built=0, calls=[], answer=AdapterResult.ok({"ok": True}))

    async def _get_adapter(_controller: Any) -> _Device:
        box.built += 1
        return _Device(box)

    monkeypatch.setattr(HypervisorService, "_get_adapter", staticmethod(_get_adapter))
    return SimpleNamespace(svc=HypervisorService(db_session), ctrl=ctrl, org=org, box=box)


async def test_a_cloudinit_update_is_staged_with_its_secrets_masked(
    db_session, proxmox, mode
) -> None:
    await proxmox.svc.update_cloudinit_config(
        proxmox.ctrl, "pve1", 101, {"ciuser": "ops", "cipassword": "guest-root-pw"}
    )

    assert [c[0] for c in proxmox.box.calls] == ["update_cloudinit_settings"]
    (row,) = await _ledger(db_session)
    assert row.feature == "direct.hypervisor.cloudinit"
    assert row.controller_id == proxmox.ctrl.id
    assert row.status == "applied"
    assert "guest-root-pw" not in str(row.payload)


async def test_a_cloudinit_regenerate_is_staged(db_session, proxmox, mode) -> None:
    await proxmox.svc.regenerate_cloudinit(proxmox.ctrl, "pve1", 101)

    (row,) = await _ledger(db_session)
    assert row.feature == "direct.hypervisor.cloudinit.regenerate"
    assert row.status == "applied"


async def test_read_only_mode_refuses_cloudinit_before_proxmox_is_contacted(
    db_session, proxmox, mode
) -> None:
    mode["read_only"] = True
    with pytest.raises(HTTPException) as refused:
        await proxmox.svc.update_cloudinit_config(proxmox.ctrl, "pve1", 101, {"ciuser": "x"})
    assert refused.value.status_code == 403
    with pytest.raises(HTTPException):
        await proxmox.svc.regenerate_cloudinit(proxmox.ctrl, "pve1", 101)
    assert proxmox.box.built == 0
    assert await _ledger(db_session) == []


async def test_the_direct_backup_restore_never_reaches_proxmox(db_session, proxmox, mode) -> None:
    with pytest.raises(ValueError, match="cannot be applied on the direct path"):
        await proxmox.svc.restore_backup(proxmox.ctrl, "pve1", "qemu", "local:backup/x", 101)
    assert proxmox.box.built == 0


# ── guest agent and remote migration (2026-12-10) ───────────────────────────
#
# These four called the adapter straight from the request: no ledger row named
# who ran which command or sent which guest where, and the direct file write
# skipped the staged path's deny-list. The chokepoint ratchet missed them, as no
# mutating prefix starts ``agent_exec``, ``agent_file_write`` or ``remote_migrate``.


async def test_a_guest_command_is_staged_with_its_stdin_only_by_size(
    db_session, proxmox, mode
) -> None:
    await proxmox.svc.agent_exec(
        proxmox.ctrl, "pve1", 101, "uname -a", "stdin-secret", confirmed=True
    )

    assert [c[0] for c in proxmox.box.calls] == ["agent_exec"]
    (row,) = await _ledger(db_session)
    assert row.feature == "direct.hypervisor.guest_agent.exec"
    assert row.status == "applied"
    assert row.payload["command"] == "uname -a"
    assert row.payload["input_data_bytes"] == len("stdin-secret")
    assert "stdin-secret" not in str(row.payload)


async def test_an_unconfirmed_guest_write_reaches_nothing(db_session, proxmox, mode) -> None:
    from app.adapters.exceptions import AdapterConfirmationRequiredError

    with pytest.raises(AdapterConfirmationRequiredError):
        await proxmox.svc.agent_exec(proxmox.ctrl, "pve1", 101, "uname -a")
    with pytest.raises(AdapterConfirmationRequiredError):
        await proxmox.svc.agent_file_write(proxmox.ctrl, "pve1", 101, "/tmp/x", "y")
    assert proxmox.box.built == 0
    assert await _ledger(db_session) == []


async def test_a_guest_file_write_is_staged_with_its_content_only_by_size(
    db_session, proxmox, mode
) -> None:
    await proxmox.svc.agent_file_write(
        proxmox.ctrl, "pve1", 101, "/tmp/motd", "file-secret", confirmed=True
    )

    assert [c[0] for c in proxmox.box.calls] == ["agent_file_write"]
    (row,) = await _ledger(db_session)
    assert row.feature == "direct.hypervisor.guest_agent.file_write"
    assert row.payload["file"] == "/tmp/motd"
    assert row.payload["content_bytes"] == len("file-secret")
    assert "file-secret" not in str(row.payload)


@pytest.mark.parametrize(
    "path", ["/etc/shadow", "/root/.ssh/authorized_keys", "/tmp/../etc/sudoers"]
)
async def test_the_direct_file_write_keeps_the_staged_paths_deny_list(
    db_session, proxmox, mode, path
) -> None:
    with pytest.raises(HTTPException) as refused:
        await proxmox.svc.agent_file_write(proxmox.ctrl, "pve1", 101, path, "x", confirmed=True)
    assert refused.value.status_code == 400
    assert proxmox.box.built == 0
    assert await _ledger(db_session) == []


async def test_a_guest_command_with_a_null_byte_is_refused(db_session, proxmox, mode) -> None:
    with pytest.raises(HTTPException) as refused:
        await proxmox.svc.agent_exec(proxmox.ctrl, "pve1", 101, "ls\x00-la", confirmed=True)
    assert refused.value.status_code == 400
    assert proxmox.box.built == 0


def _migration() -> Any:
    from app.modules.hypervisor.schemas import RemoteMigrateContainerRequest

    # model_construct: the host check is not what these tests are about.
    return RemoteMigrateContainerRequest.model_construct(
        target_host="pve-b.example.net",
        target_port=8006,
        target_user="root@pam!migrate",
        target_token="token-secret",
        target_fingerprint=None,
        target_storage="local-lvm",
        target_bridge="vmbr0",
        online=True,
        delete_source=False,
        confirmed=False,
    )


@pytest.mark.parametrize(
    ("kind", "method"),
    [("vm", "remote_migrate_vm"), ("container", "remote_migrate_container")],
)
async def test_a_remote_migration_is_staged_without_its_token(
    db_session, proxmox, mode, kind, method
) -> None:
    await getattr(proxmox.svc, method)(proxmox.ctrl, "pve1", 101, _migration())

    assert [c[0] for c in proxmox.box.calls] == [method]
    (row,) = await _ledger(db_session)
    assert row.feature == f"direct.hypervisor.{kind}.remote_migrate"
    assert row.payload["target_host"] == "pve-b.example.net"
    assert "token-secret" not in str(row.payload)


async def test_read_only_mode_refuses_guest_writes_and_migrations_first(
    db_session, proxmox, mode
) -> None:
    mode["read_only"] = True
    calls = [
        proxmox.svc.agent_exec(proxmox.ctrl, "pve1", 101, "uname -a", confirmed=True),
        proxmox.svc.agent_file_write(proxmox.ctrl, "pve1", 101, "/tmp/x", "y", confirmed=True),
        proxmox.svc.remote_migrate_vm(proxmox.ctrl, "pve1", 101, _migration()),
        proxmox.svc.remote_migrate_container(proxmox.ctrl, "pve1", 101, _migration()),
    ]
    for call in calls:
        with pytest.raises(HTTPException) as refused:
            await call
        assert refused.value.status_code == 403
    assert proxmox.box.built == 0
    assert await _ledger(db_session) == []


# ── what the PBX page shows after a write ────────────────────────────────────


async def _pbx_settings(db_session, voip) -> dict[str, Any]:
    return (
        await db_session.execute(select(PBX.settings).where(PBX.id == voip.pbx.id))
    ).scalar_one()


@pytest.mark.parametrize("index", range(5))
async def test_a_pbx_write_shows_apply_config(db_session, voip, mode, index) -> None:
    """E184: the write is in FreePBX's database and not on the running PBX until "Apply
    Config", which the page offered only after a staged change."""
    call, *_ = _pbx_writes(voip)[index]

    await call()

    assert await _pbx_settings(db_session, voip) == {"api_username": "admin", "needs_reload": True}


async def test_a_refused_pbx_write_shows_no_apply_config(db_session, voip, mode) -> None:
    """E184: nothing was written, so there is nothing to apply."""
    voip.box.answer = AdapterResult.fail("no such ring group")

    with pytest.raises(VoIPError):
        await voip.svc.delete_ring_group(voip.rg.id)

    assert "needs_reload" not in await _pbx_settings(db_session, voip)


async def _live(db_session, model, number_column, number: str) -> list[Any]:
    return list(
        (
            await db_session.execute(
                select(model).where(number_column == number, model.deleted_at.is_(None))
            )
        ).scalars()
    )


async def test_a_number_created_again_keeps_one_live_row(db_session, voip, mode) -> None:
    """E195: the number's row was still live (deleted on the PBX itself); creating it
    again added a second one, which no later sync retired."""
    made = await voip.svc.create_ring_group(
        {"pbx_id": voip.pbx.id, "group_number": "600", "name": "Support", "members": ["202"]}
    )
    (group,) = await _live(db_session, RingGroup, RingGroup.group_number, "600")
    assert (str(group.id), group.name, group.members) == (made["id"], "Support", ["202"])

    made = await voip.svc.create_pbx_extension(
        voip.pbx.id, {"extension_number": "201", "display_name": "Back office"}
    )
    (extension,) = await _live(db_session, Extension, Extension.extension_number, "201")
    assert (str(extension.id), extension.display_name) == (made["id"], "Back office")


# ── after a staged change was applied ────────────────────────────────────────


@pytest.fixture
def apply_staged(db_session, voip, monkeypatch):
    """The apply route, with a staged change the PBX just accepted."""

    async def _apply(feature: str, target_id: str, *, auto_reload: bool = False) -> Any:
        change = SimpleNamespace(
            id=uuid4(),
            feature=feature,
            target_id=target_id,
            organization_id=voip.org.id,
            site_id=voip.site.id,
            controller_id=voip.pbx.id,
            payload={"name": "Desk"},
            status="applied",
        )

        class _Staging:
            def __init__(self, _session: Any) -> None:
                pass

            async def get(self, _change_id: Any) -> Any:
                return change

            async def apply_change(self, *_a: Any, **_k: Any) -> Any:
                return change

        async def _serves_site(*_a: Any) -> None:
            return None

        monkeypatch.setattr(staged_changes, "AdapterStagingService", _Staging)
        monkeypatch.setattr(staged_changes, "assert_can_access_site", lambda *_a, **_k: None)
        monkeypatch.setattr(staged_changes, "_assert_controller_serves_site", _serves_site)
        monkeypatch.setattr(
            staged_changes,
            "_service_for_feature",
            lambda *_a: SimpleNamespace(build_applier=lambda _change: None, db=db_session),
        )
        monkeypatch.setattr(
            staged_changes, "PendingChangeResponse", SimpleNamespace(from_model=lambda c: c)
        )
        return await staged_changes.apply_change(
            change.id,
            staged_changes.ApplyPendingChangeRequest(force=True, auto_reload=auto_reload),
            SimpleNamespace(  # type: ignore[arg-type]
                id=uuid4(),
                organization_id=voip.org.id,
                is_site_limited=False,
                has_permission=lambda _name: True,
                has_min_role=lambda _name: True,
            ),
            db_session,
        )

    return _apply


@pytest.mark.parametrize("kind", ["ring_group", "extension"])
async def test_deleting_the_last_one_retires_its_row(
    db_session, voip, mode, apply_staged, kind
) -> None:
    """E195: the PBX then lists none, and an empty list retires nothing, so the deleted
    ring group stayed on the page."""
    model, column, number = {
        "ring_group": (RingGroup, RingGroup.group_number, "600"),
        "extension": (Extension, Extension.extension_number, "201"),
    }[kind]
    voip.box.answer = AdapterResult.ok([])

    await apply_staged(f"pbx.{kind}.delete", number)

    assert await _live(db_session, model, column, number) == []


class _CallsUnread(_Device):
    """A PBX whose list of calls cannot be read."""

    def __init__(self, box: SimpleNamespace, connected: bool) -> None:
        super().__init__(box)
        self.ami = SimpleNamespace(connected=connected)

    async def get_active_calls(self) -> AdapterResult:
        if self._box.calls_answer is None:
            return AdapterResult.fail("AMI action 'CoreShowChannels' timed out")
        return AdapterResult.ok(self._box.calls_answer)


@pytest.mark.parametrize(
    ("connected", "answer", "reloads", "said"),
    [
        (True, None, 0, "timed out"),
        (False, [], 0, "AMI is not connected"),
        (True, [{"channel": "PJSIP/201-1"}], 0, "1 call(s) are in progress"),
        (True, [], 1, None),
    ],
)
async def test_the_automatic_reload_needs_to_know_that_nobody_is_calling(
    voip, mode, apply_staged, monkeypatch, connected, answer, reloads, said
) -> None:
    """E187: a list of calls that could not be read was "no active calls", so the PBX was
    reloaded with calls in progress. The reply says why the reload that was asked for did
    not run: on a PBX without AMI it never does, and only the log knew."""
    voip.box.calls_answer = answer
    voip.box.answer = AdapterResult.ok([])
    monkeypatch.setattr(
        VoIPService, "_adapter_from_pbx", lambda *_a: _CallsUnread(voip.box, connected)
    )

    reply = await apply_staged("pbx.ring_group.update", "600", auto_reload=True)

    assert [c[0] for c in voip.box.calls].count("reload_pbx_config") == reloads
    note = getattr(reply, "auto_reload_note", None)
    if said is None:
        assert note is None
    else:
        assert said in note and "Use Apply Config" in note


@pytest.mark.parametrize(("already", "asked"), [(0, True), (40, False)])
async def test_a_change_that_took_long_is_answered_at_once(
    db_session, voip, mode, apply_staged, monkeypatch, already, asked
) -> None:
    """E587, review: the list of extensions and the reload came after a change that had used
    the request's time, and nginx answered 504 for a change that was made."""
    voip.box.calls_answer = []
    voip.box.answer = AdapterResult.ok([])
    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _CallsUnread(voip.box, True))
    operation = Operation()
    operation.arrived = asyncio.get_running_loop().time() - already
    held = operation_var.set(operation)
    try:
        reply = await apply_staged("pbx.extension.update", "201", auto_reload=True)
    finally:
        operation_var.reset(held)

    assert bool(voip.box.calls) is asked
    if not asked:
        assert "the PBX answers slowly" in reply.auto_reload_note
        assert "Use Apply Config" in reply.auto_reload_note
        assert (await _pbx_settings(db_session, voip))["needs_reload"] is True


async def test_an_extension_that_was_deleted_slowly_leaves_the_page(
    db_session, voip, mode, apply_staged
) -> None:
    """E587, review: the row goes without asking the PBX."""
    operation = Operation()
    operation.arrived = asyncio.get_running_loop().time() - 40
    held = operation_var.set(operation)
    try:
        await apply_staged("pbx.extension.delete", "201")
    finally:
        operation_var.reset(held)
    assert voip.box.calls == []
    assert await _live(db_session, Extension, Extension.extension_number, "201") == []


@pytest.mark.parametrize("connected", [True, False])
async def test_an_automation_is_not_told_that_nobody_is_calling(
    db_session, voip, mode, monkeypatch, connected
) -> None:
    """E187: the automation read answered ``count: 0`` for calls nobody could read, and
    the PBX page showed an empty list."""
    voip.box.calls_answer = None
    monkeypatch.setattr(
        VoIPService, "_adapter_from_pbx", lambda *_a: _CallsUnread(voip.box, connected)
    )
    ctx = SimpleNamespace(
        db=db_session, organization_id=voip.org.id, params={"pbx_id": str(voip.pbx.id)}
    )

    told = await _fabric_active_calls_handler(ctx)

    assert (told.success, told.error_code) == (False, "READ_ERROR")
    user = SimpleNamespace(organization_id=voip.org.id, accessible_site_ids=None)
    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)
    with pytest.raises(HTTPException) as refused:
        await voip_api.get_pbx_active_calls(voip.pbx.id, user, voip.svc)
    assert refused.value.status_code == (502 if connected else 503)


# ── a sync that could not read a list ────────────────────────────────────────


async def test_a_sync_says_which_list_it_could_not_read(voip, mode, monkeypatch) -> None:
    """E185: a failed extension or ring group read was "Synced 0 extensions", no error."""

    class _Half(_Device):
        rest = SimpleNamespace(api_available=True)

        async def list_extensions(self) -> AdapterResult:
            return AdapterResult.fail("the extension read timed out")

        async def list_ring_groups(self) -> AdapterResult:
            return AdapterResult.fail("the ring group read was refused")

    voip.box.answer = AdapterResult.ok([])
    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Half(voip.box))

    result = await voip.svc.sync_pbx(voip.pbx.id)

    assert (result["extensions_synced"], result["ring_groups_synced"]) == (0, 0)
    shown = "; ".join(result["errors"])
    assert "Extensions: the extension read timed out" in shown
    assert "Ring groups: the ring group read was refused" in shown


# ── the SIP password in a phone's provisioning file ──────────────────────────

SECRET = "sip-s3cret-201"


@pytest_asyncio.fixture
async def registered(db_session, voip):
    """The lobby phone on extension 201, on a PBX with an API application."""
    voip.pbx.api_client_id = "client-id"
    voip.pbx.api_client_secret_enc = encrypt_credential("client-secret")
    voip.phone.vendor = "grandstream"
    await db_session.commit()
    voip.box.answer = SECRET
    return voip


def _secret_reads(voip) -> list[tuple[Any, ...]]:
    return [args for name, args in voip.box.calls if name == "read_extension_secret"]


async def test_provision_gives_the_phone_its_sip_password(
    db_session, registered, mode, tmp_path, monkeypatch, caplog
) -> None:
    """E191: FreeSDN keeps no SIP password, so the file named the extension and left the
    password out: the provisioned phone could not register. It is read from FreePBX as
    the SIP push does, and is only in the file."""
    monkeypatch.setattr("app.modules.voip.provisioning._PROVISION_DIR", tmp_path)
    user = SimpleNamespace(organization_id=registered.org.id)
    monkeypatch.setattr(voip_api, "_org_id", lambda _user: registered.org.id)

    with caplog.at_level(logging.DEBUG):
        reply = await voip_api.provision_phone(
            registered.phone.id,
            PhoneProvisionRequest(reboot_after=False),
            user,  # type: ignore[arg-type]
            db_session,
        )

    assert _secret_reads(registered) == [("201",)]
    written = Path(reply["file_path"]).read_text(encoding="utf-8")
    assert "<P35>201</P35>" in written and f"<P34>{SECRET}</P34>" in written
    assert SECRET not in str(reply) and SECRET not in caplog.text
    await db_session.refresh(registered.phone)
    assert registered.phone.sip_password_enc is None and SECRET not in str(
        registered.phone.settings
    )


async def test_bulk_provision_asks_the_pbx_once(db_session, registered, mode, tmp_path) -> None:
    """E191: every phone gets its password, over one connection to the PBX."""
    second = Phone(
        site_id=registered.site.id,
        name="desk",
        ip_address="192.0.2.41",
        mac_address="aa:bb:cc:00:00:41",
        vendor="grandstream",
        status="online",
        lifecycle_state="managed",
        settings={},
        tags=[],
        pbx_id=registered.pbx.id,
        extension_id=registered.ext.id,
    )
    db_session.add(second)
    await db_session.commit()
    prov = ProvisioningService(db_session, tmp_path, organization_id=registered.org.id)

    result = await prov.bulk_generate_configs(
        phone_ids=[registered.phone.id, second.id], open_window=True
    )

    assert (result["generated"], result["errors"]) == (2, 0)
    assert registered.box.built == 1 and _secret_reads(registered) == [("201",)]
    files = [p.read_text(encoding="utf-8") for p in tmp_path.rglob("*.xml")]
    assert len(files) == 2 and all(f"<P34>{SECRET}</P34>" in f for f in files)


async def test_only_the_operators_provision_reads_the_password(
    db_session, registered, mode, tmp_path
) -> None:
    """E191: not the preview, and not the phone's own unauthenticated fetch."""
    prov = ProvisioningService(db_session, tmp_path, organization_id=registered.org.id)

    preview = await prov.generate_config_preview(registered.phone.id)
    fetched = await prov.generate_phone_config(registered.phone.id, write_file=False)

    assert registered.box.built == 0
    assert SECRET not in preview and "<P34>" not in fetched["xml"]


async def test_a_phones_own_p_value_wins_over_the_pbx(
    db_session, registered, mode, tmp_path
) -> None:
    """E191: an operator's own P34 for this phone is what the file holds, as before."""
    registered.phone.settings = {"p_values": {"P34": "by-hand"}}
    await db_session.commit()
    prov = ProvisioningService(db_session, tmp_path, organization_id=registered.org.id)

    result = await prov.generate_phone_config(registered.phone.id, open_window=True)

    assert registered.box.built == 0 and "<P34>by-hand</P34>" in result["xml"]


async def test_a_pbx_that_does_not_answer_does_not_stop_provision(
    db_session, registered, mode, tmp_path, monkeypatch, caplog
) -> None:
    """E191: the rest of the file is still written, without a password, and the log says
    why. The phone keeps the password it has."""

    class _Down(_Device):
        async def connect(self) -> bool:
            raise ConnectionError("no route to host")

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Down(registered.box))
    prov = ProvisioningService(db_session, tmp_path, organization_id=registered.org.id)

    with caplog.at_level(logging.WARNING):
        result = await prov.generate_phone_config(registered.phone.id, open_window=True)

    assert "<P35>201</P35>" in result["xml"] and "<P34>" not in result["xml"]
    assert "SIP passwords were not read" in caplog.text


def _more_phones(registered, *numbers: str) -> list[Phone]:
    """Grandstream phones on extensions of their own."""
    phones = []
    for n, number in enumerate(numbers, start=50):
        ext = Extension(pbx_id=registered.pbx.id, extension_number=number, display_name=number)
        phones.append(
            Phone(
                site_id=registered.site.id,
                name=f"desk {number}",
                ip_address=f"192.0.2.{n}",
                mac_address=f"aa:bb:cc:00:00:{n}",
                vendor="grandstream",
                status="online",
                lifecycle_state="managed",
                settings={},
                tags=[],
                pbx_id=registered.pbx.id,
                extension=ext,
            )
        )
    return phones


async def _bulk(db_session, registered, tmp_path) -> dict[str, Any]:
    """Provision the lobby phone (201) and three more (202 to 204)."""
    phones = _more_phones(registered, "202", "203", "204")
    db_session.add_all(phones)
    await db_session.commit()
    prov = ProvisioningService(db_session, tmp_path, organization_id=registered.org.id)
    ids = [registered.phone.id, *(p.id for p in phones)]
    result = await prov.bulk_generate_configs(phone_ids=ids, open_window=True)
    assert (result["generated"], result["errors"]) == (4, 0)
    return result


@pytest.mark.parametrize(
    ("raised", "asked", "without"),
    [
        # FreePBX refuses one extension and answers for the others
        (FreePBXApiError("no such extension", status_code=400), 4, 1),
        # the PBX is gone, or in trouble: the others are not asked for
        (FreePBXConnectionError("FreePBX GraphQL request failed: timed out"), 2, 3),
        (FreePBXAuthError("the token was refused"), 2, 3),
        (FreePBXApiError("FreePBX GraphQL returned HTTP 502", status_code=502), 2, 3),
    ],
)
async def test_many_phones_do_not_wait_for_a_pbx_that_is_gone(
    db_session, registered, mode, tmp_path, monkeypatch, raised, asked, without
) -> None:
    """E191: every extension was asked for after a timeout too, 15 seconds each inside the
    request. Each phone left without a password is named, with the reason."""

    class _Drops(_Device):
        async def read_extension_secret(self, number: str) -> str:
            self._box.calls.append(("read_extension_secret", (number,)))
            if number == "202":
                raise raised
            return SECRET

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Drops(registered.box))

    result = await _bulk(db_session, registered, tmp_path)

    assert len(_secret_reads(registered)) == asked
    files = [p.read_text(encoding="utf-8") for p in tmp_path.rglob("*.xml")]
    assert sum("<P34>" not in f for f in files) == without
    warnings = result["warnings"]
    assert len(warnings) == without and {w["mac"] for w in warnings} >= {"aa:bb:cc:00:00:50"}
    assert all("no SIP password" in w["warning"] and str(raised) in w["warning"] for w in warnings)


async def test_many_slow_reads_end_in_time(
    db_session, registered, mode, tmp_path, monkeypatch
) -> None:
    """E191: all of them together have one time limit; the web server ends the request."""

    class _Slow(_Device):
        async def read_extension_secret(self, number: str) -> str:
            self._box.calls.append(("read_extension_secret", (number,)))
            if number != "201":
                await asyncio.sleep(5)
            return SECRET

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Slow(registered.box))
    monkeypatch.setattr("app.modules.voip.provisioning._SIP_SECRETS_TIME_LIMIT", 0.5, raising=False)

    result = await _bulk(db_session, registered, tmp_path)

    assert _secret_reads(registered) == [("201",), ("202",)]
    assert len(result["warnings"]) == 3
    assert all("took too long" in w["warning"] for w in result["warnings"])


@pytest.mark.parametrize(
    ("vendor", "api_application", "reason"),
    [
        ("yealink", True, "only for Grandstream phones"),
        ("grandstream", False, "only with a FreePBX API application"),
    ],
)
async def test_a_file_without_a_password_says_so(
    db_session, registered, mode, tmp_path, vendor, api_application, reason
) -> None:
    """E191: the phone does not register, and Provision said nothing about it."""
    registered.phone.vendor = vendor
    if not api_application:
        registered.pbx.api_client_id = None
    await db_session.commit()
    prov = ProvisioningService(db_session, tmp_path, organization_id=registered.org.id)

    result = await prov.generate_phone_config(registered.phone.id, open_window=True)

    assert "no SIP password" in result["sip_password_note"]
    assert reason in result["sip_password_note"]
    assert registered.box.built == 0


async def test_a_file_with_its_password_says_nothing(
    db_session, registered, mode, tmp_path
) -> None:
    prov = ProvisioningService(db_session, tmp_path, organization_id=registered.org.id)
    result = await prov.generate_phone_config(registered.phone.id, open_window=True)
    assert result["sip_password_note"] is None


async def test_the_templates_own_password_stays_on_top(
    db_session, registered, mode, tmp_path
) -> None:
    """E191: an operator's P34 in the template's raw values was used before FreeSDN read
    the PBX's, and was then replaced by it."""
    template = ConfigTemplate(
        site_id=registered.site.id,
        name="lobby",
        vendor="grandstream",
        raw_overrides={"P34": "from-template"},
    )
    db_session.add(template)
    await db_session.flush()
    registered.phone.config_template_id = template.id
    await db_session.commit()
    prov = ProvisioningService(db_session, tmp_path, organization_id=registered.org.id)

    result = await prov.generate_phone_config(registered.phone.id, open_window=True)

    assert "<P34>from-template</P34>" in result["xml"] and SECRET not in result["xml"]
    assert result["sip_password_note"] is None


# ── what the direct writes send ──────────────────────────────────────────────


async def test_the_pages_own_writes_are_what_freepbx_declares(voip, mode, monkeypatch) -> None:
    """E183: the page always sends a ring time, a number, and FreePBX takes only text there:
    every new ring group was refused. The stand-in checks types as FreePBX does."""
    client, rec = _oauth_client()

    class _Strict(_Device):
        async def create_ring_group(self, data: dict[str, Any]) -> AdapterResult:
            return AdapterResult.ok(await client.create_ring_group(data))

        async def create_extension(self, number: str, data: dict[str, Any]) -> AdapterResult:
            return AdapterResult.ok(await client.create_extension(number, data))

        async def update_extension(self, number: str, data: dict[str, Any]) -> AdapterResult:
            return AdapterResult.ok(
                await client_of(pbx).update_extension(number, data, astdb=pbx.astdb)
            )

    pbx = FakeFreePbx()
    pbx.add_user("201", name="Desk")
    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Strict(voip.box))
    group = RingGroupCreate(
        pbx_id=voip.pbx.id, group_number="601", name="Support", members=["201"], ring_time=25
    )
    await voip.svc.create_ring_group(group.model_dump())
    sent = rec.last_vars["input"]
    assert (sent["groupNumber"], sent["ringTime"], sent["groupPrefix"]) == ("601", "25", "")

    made = ExtensionCreate(
        extension_number="202",
        display_name="Back office",
        caller_id_number="5550107911",
        voicemail_enabled=True,
        voicemail_pin="4821",
    )
    await voip.svc.create_pbx_extension(voip.pbx.id, made.model_dump())
    assert rec.last_vars["input"]["vmEnable"] is True
    changed = ExtensionUpdate(display_name="Reception", caller_id_number="5550107912")
    await voip.svc.update_pbx_extension(voip.pbx.id, "201", changed.model_dump(exclude_unset=True))
    assert pbx.users["201"]["name"] == "Reception"


@pytest.mark.parametrize("answered", [True, False])
async def test_a_failed_connection_test_is_not_seeing_the_pbx(
    db_session, voip, mode, answered
) -> None:
    """The test of a saved PBX set "last seen" to now when nothing had answered."""
    before = datetime(2026, 12, 1, tzinfo=UTC)
    voip.pbx.last_seen = before
    await db_session.commit()
    voip.box.answer = AdapterResult.ok({}) if answered else AdapterResult.fail("all failed")

    out = await voip.svc.connect_pbx(voip.pbx.id)

    assert out["status"] == ("connected" if answered else "failed")
    await db_session.refresh(voip.pbx)
    assert (voip.pbx.last_seen > before) is answered


# ── a number to dial ─────────────────────────────────────────────────────────


async def test_an_international_number_can_be_dialled(voip, mode, monkeypatch) -> None:
    """E201: the API takes ``+15551234567`` and the service refused it, which the page
    showed as "PBX communication error"."""
    dialled: list[str] = []

    class _Dialler(_Device):
        async def extension_channel(self, extension: str) -> str:
            return f"PJSIP/{extension}"

        async def originate_call(self, *, exten: str, **_kwargs: Any) -> AdapterResult:
            dialled.append(exten)
            return AdapterResult.ok({"ok": True})

        async def transfer_call(self, _channel: str, exten: str, *_a: Any, **_k: Any) -> Any:
            dialled.append(exten)
            return AdapterResult.ok({"ok": True})

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Dialler(voip.box))

    await voip.svc.originate_call(voip.pbx.id, "201", "+15551234567")
    await voip.svc.transfer_call(voip.pbx.id, "PJSIP/201-00000001", "+15557654321")

    assert dialled == ["+15551234567", "+15557654321"]


@pytest.mark.parametrize("number", ["+", "1+2", "++1", "201\n", "201\r\nAction: Logoff", ""])
async def test_a_plus_is_allowed_only_in_front(voip, mode, number) -> None:
    """E201: nothing else got through with it."""
    with pytest.raises(VoIPError):
        await voip.svc.originate_call(voip.pbx.id, "201", number)

    assert voip.box.built == 0
