# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A staged Proxmox change with a key its applier would leave out is refused.

E915: a configuration change lost the settings that are not on the list and said applied.
E916: a prune with a misspelt key deleted by the storage's own retention, or for every guest.
E942: the confirmation that an apply adds is no such key.
"""

import re
from pathlib import Path
from unittest.mock import AsyncMock
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.adapters.proxmox.adapter import CHANGED_SINCE_READ
from app.services import adapter_preflight_common
from app.services.adapter_preflight_common import payload_flag
from app.services.adapter_proxmox_container import GatewayProxmoxContainerService
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService
from app.services.adapter_staging import AdapterStagingService
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows

GUEST = {"node": "pve1", "vmid": 101}
PRUNE = {"node": "pve1", "storage": "local"}
CONFIGS = ["proxmox.vm.config", "proxmox.container.config"]


async def _stage(c, feature, payload, operation="create"):
    async with c.sessions() as db:
        return await AdapterStagingService(db).stage_change(
            organization_id=c.org,
            site_id=c.site,
            controller_id=c.controller,
            feature=feature,
            operation=operation,
            target_id="101",
            payload=payload,
            actor_id=c.user.id,
        )


async def _refused(c, feature, payload, *names, operation="create"):
    with pytest.raises(HTTPException) as refused:
        await _stage(c, feature, payload, operation)
    assert refused.value.status_code == 400
    detail = str(refused.value.detail)
    assert "nothing was staged" in detail
    for name in names:
        assert repr(name) in detail
    assert await rows(c) == []
    return detail


@pytest.mark.parametrize("nested", [False, True], ids=["flat", "in-config"])
@pytest.mark.parametrize(
    ("feature", "setting"),
    [
        ("proxmox.vm.config", "cpulimit"),
        ("proxmox.vm.config", "delete"),
        ("proxmox.vm.config", "scsi"),
        ("proxmox.vm.config", "hookscript"),
        ("proxmox.container.config", "lock"),
        ("proxmox.container.config", "hookscript"),
        ("proxmox.vm.cloudinit", "cores"),
    ],
)
async def test_a_setting_that_would_be_lost_is_refused(power, feature, setting, nested):
    """E915."""
    settings = {"nameserver": "192.0.2.53", setting: "1"}
    payload = {**GUEST, "config": settings} if nested else {**GUEST, **settings}
    detail = await _refused(power, feature, payload, setting, operation="update")
    assert "nameserver" not in detail


@pytest.mark.parametrize("feature", CONFIGS)
async def test_a_setting_beside_config_is_refused(power, feature):
    """E915: with ``config`` given, the applier reads no setting beside it."""
    payload = {**GUEST, "config": {"cores": 4}, "memory": 2048}
    await _refused(power, feature, payload, "memory", operation="update")


@pytest.mark.parametrize("feature", [*CONFIGS, "proxmox.vm.cloudinit"])
async def test_a_config_that_is_not_an_object_is_refused(power, feature):
    """E915: a list of settings has no names to check, and none would be set."""
    with pytest.raises(HTTPException) as refused:
        await _stage(power, feature, {**GUEST, "config": ["cores"]}, "update")
    assert refused.value.status_code == 400
    assert await rows(power) == []


@pytest.mark.parametrize(
    ("payload", "name"),
    [
        ({**PRUNE, "keep-last": 3}, "keep-last"),
        ({**PRUNE, "keep_last": 3, "vm_id": 101}, "vm_id"),
        ({**PRUNE, "keep_last": 3, "keep_houry": 2}, "keep_houry"),
        ({**PRUNE, "keep_last": 3, "vm_type": "qemu"}, "vm_type"),
    ],
)
async def test_a_prune_with_a_misspelt_key_is_refused(power, payload, name):
    """E916."""
    await _refused(power, "proxmox.backup.prune", payload, name)


@pytest.mark.parametrize(
    ("feature", "payload", "name"),
    [
        ("proxmox.vm.clone", {**GUEST, "newid": 201, "target_storage": "fast"}, "target_storage"),
        ("proxmox.container.clone", {**GUEST, "newid": 201, "name": "web"}, "name"),
        (
            "proxmox.vm.migrate",
            {**GUEST, "target": "pve2", "target_storage": "fast"},
            "target_storage",
        ),
        ("proxmox.container.migrate", {**GUEST, "target": "pve2", "live": True}, "live"),
        ("proxmox.vm.remote_migrate", {**GUEST, "delete-source": False}, "delete-source"),
        ("proxmox.container.remote_migrate", {**GUEST, "deletesource": False}, "deletesource"),
        ("proxmox.backup.run", {**GUEST, "storage": "nas", "compression": "0"}, "compression"),
        (
            "proxmox.vm.guest_agent_file_write",
            {**GUEST, "file": "/tmp/x", "append": True},
            "append",
        ),
    ],
)
async def test_other_changes_name_the_option_they_do_not_take(power, feature, payload, name):
    """E915, E916: the same loss: a remote migration with ``delete-source`` for
    ``delete_source`` removed the guest at its source."""
    await _refused(power, feature, payload, name)


@pytest.mark.parametrize(
    ("feature", "operation", "payload"),
    [
        ("proxmox.vm.config", "update", {**GUEST, "cores": 4, "scsi1": "local:8", "tags": ""}),
        ("proxmox.vm.config", "update", {**GUEST, "config": {"cores": 4, "ipconfig0": "ip=dhcp"}}),
        ("proxmox.container.config", "update", {**GUEST, "cpulimit": 2, "mp0": "local:8,mp=/x"}),
        ("proxmox.vm.cloudinit", "update", {**GUEST, "config": {"ciuser": "ops"}}),
        ("proxmox.vm.clone", "create", {**GUEST, "newid": 201, "name": "web", "full": True}),
        ("proxmox.container.clone", "create", {**GUEST, "newid": 201, "hostname": "web"}),
        # What the guest page's migration stages, for both kinds of guest.
        (
            "proxmox.vm.migrate",
            "create",
            {**GUEST, "target": "pve2", "online": True, "restart": False},
        ),
        ("proxmox.vm.guest_agent_exec", "create", {**GUEST, "command": "uname -a"}),
        # What the backup page's prune stages.
        ("proxmox.backup.prune", "create", {**PRUNE, "vmid": 101, "keep_last": 3}),
        ("proxmox.backup.prune", "create", {**PRUNE, "keep_monthly": 2, "confirmed": True}),
    ],
)
async def test_the_keys_a_change_takes_are_staged(power, feature, operation, payload):
    """E915, E916: nothing that worked is refused."""
    change = await _stage(power, feature, payload, operation)
    assert change.status == "pending"
    expected = {k: v for k, v in payload.items() if k != "confirmed"}
    assert {k: v for k, v in change.payload.items() if k != "command_form"} == expected


@pytest.mark.parametrize(
    ("feature", "operation", "payload"),
    [
        ("proxmox.vm.stop", "create", {}),
        ("proxmox.vm.destroy", "delete", {}),
        ("proxmox.container.migrate", "create", {"target": "pve2"}),
    ],
)
async def test_a_change_that_names_two_guests_is_refused(power, feature, operation, payload):
    """E1394: the route's guest (101) was changed, while the payload named another one: the
    look for a running operation asked for that one."""
    payload = {"node": "pve1", "vmid": 102, **payload}
    with pytest.raises(HTTPException) as refused:
        await _stage(power, feature, payload, operation)
    assert refused.value.status_code == 400
    assert "names two guests, '101' and '102'" in str(refused.value.detail)
    assert await rows(power) == []


@pytest.mark.parametrize(
    ("feature", "service"),
    [
        ("proxmox.vm.clone", GatewayProxmoxVmService),
        ("proxmox.container.clone", GatewayProxmoxContainerService),
    ],
)
@pytest.mark.parametrize(("full", "sent"), [("false", None), (False, None), ("true", ["1"])])
async def test_a_linked_clone_stays_one(power, feature, service, full, sent):
    """E1396: the text "false" made a full clone, with a copy of every disk."""
    forms = []

    async def proxmox(request):
        if request.method != "GET":
            forms.append(parse_qs(request.content.decode()))
        return httpx.Response(200, json={"data": None})

    power.handler = proxmox
    change = await _stage(power, feature, {**GUEST, "newid": 201, "full": full})
    async with power.sessions() as db:
        await AdapterStagingService(db).apply_change(
            change.id,
            force=True,
            confirmed=True,
            actor_id=power.user.id,
            applier=service(db).build_applier(None),
        )
    [form] = forms
    assert form.get("full") == sent


async def test_a_clone_that_is_neither_full_nor_linked_is_refused(power):
    """E1396."""
    with pytest.raises(HTTPException) as refused:
        await _stage(power, "proxmox.vm.clone", {**GUEST, "newid": 201, "full": "maybe"})
    assert refused.value.status_code == 400 and await rows(power) == []


@pytest.mark.parametrize("confirmed", [False, True])
@pytest.mark.parametrize(
    "shape",
    [
        lambda settings: {**GUEST, **settings},
        lambda settings: {**GUEST, "config": settings},
        lambda settings: {**GUEST, "config": {**settings, "confirmed": True}},
    ],
    ids=["flat", "in-config", "confirmed-in-config"],
)
@pytest.mark.parametrize(
    ("feature", "service", "setting"),
    [
        ("proxmox.vm.cloudinit", GatewayProxmoxVmService, ("ciuser", "ops")),
        ("proxmox.vm.config", GatewayProxmoxVmService, ("cores", "4")),
        ("proxmox.container.config", GatewayProxmoxContainerService, ("cores", "4")),
    ],
)
async def test_the_confirmation_of_an_apply_is_no_setting(
    power, feature, service, setting, shape, confirmed
):
    """E942: every apply adds ``confirmed`` to the payload, and a cloud-init change with its
    settings beside the guest was refused for that key each time."""
    key, value = setting
    sent = []

    async def proxmox(request):
        if request.method != "GET":
            sent.append(parse_qs(request.content.decode()))
        return httpx.Response(200, json={"data": None})

    power.handler = proxmox
    change = await _stage(power, feature, shape({key: value}), "update")
    async with power.sessions() as db:
        applied = await AdapterStagingService(db).apply_change(
            change.id,
            force=True,
            confirmed=confirmed,
            actor_id=power.user.id,
            applier=service(db).build_applier(None),
        )
    assert (applied.status, applied.failure_reason) == ("applied", None)
    assert sent == [{key: [value]}]


async def _applied(c, feature, settings, guest):
    """What a staged change of ``settings`` sends to a guest that has the config ``guest``."""
    calls = []

    async def proxmox(request):
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        calls.append((request.method, form))
        return httpx.Response(200, json={"data": guest if request.method == "GET" else None})

    c.handler = proxmox
    change = await _stage(c, feature, {**GUEST, "config": settings}, "update")
    async with c.sessions() as db:
        applied = await AdapterStagingService(db).apply_change(
            change.id,
            force=True,
            confirmed=True,
            actor_id=c.user.id,
            applier=GatewayProxmoxVmService(db).build_applier(None),
        )
    assert (applied.status, applied.failure_reason) == ("applied", None)
    return calls


@pytest.mark.parametrize("feature", ["proxmox.vm.cloudinit", "proxmox.vm.config"])
async def test_a_staged_address_keeps_the_gateway(power, feature):
    """E1067, E1088: a staged change sent the address alone, as the direct save did."""
    guest = {"ipconfig0": "ip=192.0.2.4/24,gw=192.0.2.1", "digest": "a" * 40}
    calls = await _applied(power, feature, {"ipconfig0": "ip=192.0.2.5/24"}, guest)
    sent = {"ipconfig0": "ip=192.0.2.5/24,gw=192.0.2.1", "digest": "a" * 40}
    assert [form for method, form in calls if method != "GET"] == [sent]


async def test_a_staged_address_goes_with_the_other_settings(power):
    """E1088: they stay in the one write."""
    guest = {"ipconfig0": "ip=192.0.2.4/24,gw=192.0.2.1", "digest": "a" * 40}
    settings = {"cores": 4, "tags": "", "ipconfig0": "ip=192.0.2.5/24"}
    calls = await _applied(power, "proxmox.vm.config", settings, guest)
    assert [form for method, form in calls if method != "GET"] == [
        {
            "cores": "4",
            "delete": "tags",
            "ipconfig0": "ip=192.0.2.5/24,gw=192.0.2.1",
            "digest": "a" * 40,
        }
    ]


async def test_a_staged_address_refused_for_its_digest_is_failed_not_unknown(power):
    """The change stayed in ``reconciliation_required`` and blocked the guest's reviewed
    changes, its deletion and its migration, though Proxmox had written nothing."""
    calls = []

    async def proxmox(request):
        calls.append(request.method)
        if request.method == "GET":
            guest = {"ipconfig0": "ip=192.0.2.4/24,gw=192.0.2.1", "digest": "a" * 40}
            return httpx.Response(200, json={"data": guest})
        text = "checksum mismatch (file change by other user?)\n"
        return httpx.Response(500, json={"data": None, "message": text})

    power.handler = proxmox
    settings = {"ipconfig0": "ip=192.0.2.5/24"}
    change = await _stage(
        power, "proxmox.vm.config", {**GUEST, "config": settings}, operation="update"
    )
    async with power.sessions() as db:
        with pytest.raises(HTTPException):
            await AdapterStagingService(db).apply_change(
                change.id,
                force=True,
                confirmed=True,
                actor_id=power.user.id,
                applier=GatewayProxmoxVmService(db).build_applier(None),
            )

    (row,) = await rows(power)
    assert row.status == "failed"
    assert CHANGED_SINCE_READ in row.failure_reason
    assert calls.count("PUT") == 1


async def test_a_staged_change_without_an_address_reads_nothing(power):
    """E1088: as before."""
    calls = await _applied(power, "proxmox.vm.config", {"cores": 4}, {"digest": "a" * 40})
    assert calls == [("PUT", {"cores": "4"})]


@pytest.mark.parametrize(
    ("feature", "payload", "later"),
    [
        ("proxmox.vm.config", {**GUEST, "cores": 4}, {"cpulimit": 2}),
        ("proxmox.backup.prune", {**PRUNE, "keep_last": 3}, {"vm_id": 101}),
    ],
)
async def test_a_change_staged_before_the_check_is_not_applied(power, feature, payload, later):
    """E915, E916: it waited over the upgrade; it stays, to be discarded."""
    change = await _stage(power, feature, payload)
    async with power.sessions() as db:
        row = await db.get(type(change), change.id)
        row.payload = {**payload, **later}
        await db.commit()
    applier = AsyncMock(return_value=AdapterResult.ok(None))
    async with power.sessions() as db:
        with pytest.raises(HTTPException) as refused:
            await AdapterStagingService(db).apply_change(
                change.id, force=True, confirmed=True, actor_id=power.user.id, applier=applier
            )
    assert refused.value.status_code == 400
    assert "discard this change" in str(refused.value.detail)
    applier.assert_not_awaited()
    (row,) = await rows(power)
    assert row.status == "pending"


_MOVE = {**GUEST, "target_endpoint": "e", "target_storage": "1", "target_bridge": "1"}


@pytest.mark.parametrize(
    ("feature", "payload", "key"),
    [
        ("proxmox.vm.remote_migrate", _MOVE, "delete_source"),
        ("proxmox.container.remote_migrate", _MOVE, "delete_source"),
        ("proxmox.container.remote_migrate", _MOVE, "restart"),
        ("proxmox.vm.migrate", {**GUEST, "target": "pve2"}, "online"),
        ("proxmox.container.migrate", {**GUEST, "target": "pve2"}, "restart"),
        ("proxmox.snapshot.create", {**GUEST, "snapname": "a"}, "vmstate"),
        ("proxmox.backup.restore", {**GUEST, "archive": "local:backup/a"}, "start"),
    ],
)
async def test_a_yes_or_no_that_is_neither_is_not_staged(power, feature, payload, key):
    """E1334."""
    with pytest.raises(HTTPException, match="has to be true or false"):
        await _stage(power, feature, {**payload, key: "off"})
    assert await rows(power) == []


@pytest.mark.parametrize(
    ("value", "read"),
    [
        (True, True),
        ("true", True),
        (" True ", True),
        (1, True),
        (False, False),
        ("false", False),
        ("False", False),
        ("0", False),
        (0, False),
    ],
)
def test_the_text_false_is_no(value, read):
    """E1334: bool("false") is True, and a remote migration deleted its source guest."""
    assert payload_flag({"delete_source": value}, "delete_source", not read) is read
    assert payload_flag({}, "delete_source", read) is read
    assert payload_flag({"delete_source": None}, "delete_source", read) is read


@pytest.mark.parametrize("value", ["", "no", "yes", 2, 1.0, [], {}, ["false"]])
def test_anything_else_is_refused(value):
    with pytest.raises(HTTPException) as refused:
        payload_flag({"delete_source": value}, "delete_source", False)
    assert refused.value.status_code == 400


def test_no_staged_flag_is_read_by_its_truth():
    """E1334: the next flag of an applier is read the same way."""
    services = Path(adapter_preflight_common.__file__).parent
    by_truth = re.compile(r"(?<!`)bool\(\s*payload(?:\.get\(|\[)[^)]*\)")
    read = {
        path.name: by_truth.findall(path.read_text("utf-8"))
        for path in services.glob("adapter_*.py")
        if path.name != "adapter_preflight_common.py"
    }
    assert len(read) > 50
    assert {name: calls for name, calls in read.items() if calls} == {}
