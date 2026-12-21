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

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.core.crypto import encrypt_credential
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.security_audit import AuditLogRecord
from app.models.staging import AdapterPendingChange
from app.modules.voip.models import PBX, Extension, Phone, RingGroup
from app.modules.voip.service import VoIPError, VoIPService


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

    with pytest.raises(VoIPError):
        await voip.svc.delete_pbx_extension(voip.pbx.id, "201")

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

    assert [c[0] for c in proxmox.box.calls] == ["update_guest_cloudinit"]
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
    from app.modules.hypervisor.schemas import RemoteMigrateRequest

    # model_construct: the host check is not what these tests are about.
    return RemoteMigrateRequest.model_construct(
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
