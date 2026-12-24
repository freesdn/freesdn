# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Proxmox writes, replayed from recordings of the REAL lab cluster (Proxmox VE 9).

Each scenario is a lifecycle as the staged appliers run it (``services/adapter_proxmox_*``
and ``hypervisor_creation``: the adapter's write with ``force=True`` inside the apply
window ``AdapterStagingService.apply_change`` opens), each step read back on the cluster:
create, config, snapshot, rollback, snapshot delete, start, stop, offline migrate and
back, full clone to another node, backup (vzdump), restore into a new VMID, archive
deletion, delete; for a container: create from the lab's Debian template with nesting
(no password and no SSH key: nobody can log in), config, snapshots, power, migrate,
clone, delete; for HA: a stopped VM put under HA, a node-affinity rule for it created,
changed and deleted, the VM out of HA again; for the firewall (the reviewed
``proxmox.firewall.operation`` writes, each with Proxmox's own digest): a VM's firewall
options set, two rules created, one changed, moved and both deleted, and a disabled rule
created and deleted at cluster and node level (the lab cluster's firewall is off, so
nothing is filtered); for backup jobs (``hypervisor_backup_jobs``): a disabled job for
the lab's VM 201 created with FreeSDN's own ID and keep-all retention, changed and
deleted (disabled: it never runs); for storage (``hypervisor_storage_operations``): a
16 KiB file uploaded to ``local`` as an ISO with its SHA-256, one with a wrong checksum
refused by Proxmox's own check, the ISO deleted; for task control
(``hypervisor_task_control``): a running shutdown task of a VM without an OS stopped;
for the backup prune (``proxmox.backup.prune``): three backups of a guest, Proxmox's dry
run with the keep options marking what the prune then deletes; for node power (the
reviewed ``node.reboot`` and ``node.shutdown``): a node without running guests rebooted
(gone, back with a new uptime) or shut down (gone), the cluster quorate throughout; for
certificates (``hypervisor_certificates``): a throwaway certificate uploaded to a node
with a pveproxy restart, read back by its fingerprint, replaced with ``overwrite``, then
deleted.
Every Proxmox task is waited for through ``get_task_status`` until
it stops with ``OK``. Replay checks each request body against the one the cluster accepted
(tests/fixtures_harness), so a payload change fails here.

RECORD ONLY AGAINST THE DISPOSABLE LAB CLUSTER (fsdnlab-pve, pool fsdnlab on h4; never the
office cluster). Besides FREESDN_RECORD_FIXTURES=1 and FREESDN_CASSETTE_DIR (off-repo) it
needs FREESDN_RECORD_HOST (a lab node), FREESDN_RECORD_USERNAME / _PASSWORD (an API token
as ``user@realm!name`` and its secret) and FREESDN_RECORD_WRITES set to the same host.
The guests are VMIDs 9901-9910 named ``fsdn-cassette`` (VMs without an OS and containers,
1 GB disks on the shared ``rbdlab``); a leftover from an interrupted recording is removed first, and
only if it carries that name. Node power needs one more opt-in to record
(FREESDN_RECORD_NODE_POWER=1; never pve1, which the recording connects through), and the
shutdown leaves pve2 off: start it again on h4 after recording. The certificate's key
comes from FREESDN_RECORD_CERT_KEY (see ``CASSETTE_CERT``).

Absent cassettes skip (public CI).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import tempfile
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.exceptions import AdapterConfirmationRequiredError
from app.adapters.proxmox.adapter import CHANGED_SINCE_READ
from app.adapters.proxmox.permissions import has_privileges
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import recording_enabled, use_cassette

HOME, AWAY = "pve1", "pve2"
NAME = "fsdn-cassette"
DISK = "rbdlab"
BACKUPS = "local"
TEMPLATE = "local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst"

Scenario = Callable[[Any], Awaitable[None]]


async def _finished(px: Any, result: Any) -> None:
    """Wait for the Proxmox task a write answered with; it must stop with ``OK``."""
    assert result.success, result.error
    data = result.data
    upid = data.get("upid") if isinstance(data, dict) else data
    if upid is None:  # a synchronous change (a config PUT answers null)
        return
    assert isinstance(upid, str) and upid.startswith("UPID:"), upid
    node = upid.split(":")[1]
    for _ in range(900):
        got = await px.get_task_status(node, upid)
        assert got.success, got.error
        if got.data.status == "stopped":
            assert got.data.exitstatus == "OK", (got.data.task_type, got.data.exitstatus)
            return
        if recording_enabled():  # a replay serves the recorded answers in order
            await asyncio.sleep(1)
    raise AssertionError(f"task {got.data.task_type} did not finish")


async def _guests(px: Any) -> dict[int, Any]:
    got = await px.get_all_vms()
    assert got.success, got.error
    return {vm.vmid: vm for vm in got.data}


async def _absent(px: Any, *vmids: int) -> None:
    """Remove a guest an interrupted recording left; only this test's own."""
    guests = await _guests(px)
    for vmid in vmids:
        vm = guests.get(vmid)
        if vm is None:
            continue
        assert vm.name == NAME, f"VMID {vmid} is not this test's guest"
        lxc = vm.vm_type == "lxc"
        if vm.status == "running":
            stop = px.stop_container if lxc else px.stop_vm
            await _finished(px, await stop(vm.node, vmid, force=True))
        await _finished(px, await px.delete_vm(vm.node, vmid, vm.vm_type, force=True))


async def _create(px: Any, vmid: int, node: str = HOME) -> None:
    made = await px.create_vm(
        node, vmid, name=NAME, cores=1, memory=128, storage=DISK, disk_size="1G",
        cpu_type="x86-64-v2-AES", description="fsdn cassette, deleted by the same run",
        force=True,
    )
    await _finished(px, made)
    config = await px.get_vm_config(node, vmid)
    assert config.success, config.error
    assert config.data["name"] == NAME
    assert config.data["scsi0"].startswith(f"{DISK}:vm-{vmid}-disk-")


async def _delete(px: Any, node: str, vmid: int) -> None:
    await _finished(px, await px.delete_vm(node, vmid, force=True))
    assert vmid not in await _guests(px)


async def config_and_snapshots(px: Any) -> None:
    vmid = 9901
    await _absent(px, vmid)
    await _create(px, vmid)

    async def tags() -> str:
        got = await px.get_vm_config(HOME, vmid)
        assert got.success, got.error
        return got.data.get("tags", "")

    await _finished(px, await px.update_vm_config(HOME, vmid, {"tags": "fsdn-a"}, force=True))
    assert await tags() == "fsdn-a"
    await _finished(
        px, await px.create_snapshot(HOME, vmid, "fsdn_snap", "fsdn cassette", force=True)
    )
    snaps = await px.get_snapshots(HOME, vmid)
    assert snaps.success, snaps.error
    assert "fsdn_snap" in [s.name for s in snaps.data]
    await _finished(px, await px.update_vm_config(HOME, vmid, {"tags": "fsdn-b"}, force=True))
    assert await tags() == "fsdn-b"
    await _finished(px, await px.rollback_snapshot(HOME, vmid, "fsdn_snap", force=True))
    assert await tags() == "fsdn-a"
    await _finished(px, await px.delete_snapshot(HOME, vmid, "fsdn_snap", force=True))
    snaps = await px.get_snapshots(HOME, vmid)
    assert snaps.success, snaps.error
    assert "fsdn_snap" not in [s.name for s in snaps.data]
    await _delete(px, HOME, vmid)


async def power_and_migrate(px: Any) -> None:
    vmid = 9902
    await _absent(px, vmid)
    await _create(px, vmid)

    async def status(node: str) -> str:
        got = await px.get_vm_status(node, vmid)
        assert got.success, got.error
        return got.data.status

    await _finished(px, await px.start_vm(HOME, vmid, force=True))
    assert await status(HOME) == "running"
    await _finished(px, await px.stop_vm(HOME, vmid, force=True))
    assert await status(HOME) == "stopped"
    await _finished(px, await px.migrate_vm(HOME, vmid, AWAY, online=False, force=True))
    assert (await _guests(px))[vmid].node == AWAY
    await _finished(px, await px.migrate_vm(AWAY, vmid, HOME, online=False, force=True))
    assert (await _guests(px))[vmid].node == HOME
    await _delete(px, HOME, vmid)


async def clone_backup_restore(px: Any) -> None:
    src, clone, restored = 9903, 9904, 9905
    await _absent(px, src, clone, restored)
    await _create(px, src)

    made = await px.clone_vm(
        HOME, src, clone, name=NAME, target=AWAY, full=True, storage=DISK, force=True
    )
    await _finished(px, made)
    config = await px.get_vm_config(AWAY, clone)
    assert config.success, config.error
    assert config.data["name"] == NAME
    assert config.data["scsi0"].startswith(f"{DISK}:vm-{clone}-disk-")
    await _delete(px, AWAY, clone)

    async def archives() -> list[str]:
        got = await px.get_storage_content(HOME, BACKUPS, "backup", vmid=src)
        assert got.success, got.error
        return [row["volid"] for row in got.data]

    for volid in await archives():  # an interrupted recording's archive of this guest
        await _finished(px, await px.delete_storage_volume(HOME, BACKUPS, volid, force=True))
    await _finished(px, await px.run_backup(HOME, src, BACKUPS, force=True))
    found = await archives()
    assert len(found) == 1, found
    volid = found[0]
    assert volid.startswith(f"{BACKUPS}:backup/vzdump-qemu-{src}-")

    await _finished(
        px, await px.restore_backup(HOME, "qemu", volid, restored, storage=DISK, force=True)
    )
    config = await px.get_vm_config(HOME, restored)
    assert config.success, config.error
    assert config.data["name"] == NAME
    assert config.data["scsi0"].startswith(f"{DISK}:vm-{restored}-disk-")
    await _delete(px, HOME, restored)

    await _finished(px, await px.delete_storage_volume(HOME, BACKUPS, volid, force=True))
    assert await archives() == []
    await _delete(px, HOME, src)


async def container_lifecycle(px: Any) -> None:
    ct, copy = 9906, 9907
    await _absent(px, ct, copy)
    made = await px.create_container(
        HOME, ct, ostemplate=TEMPLATE, hostname=NAME, memory=128, swap=0, storage=DISK,
        rootfs_size="1", net_ip="manual", description="fsdn cassette, deleted by the same run",
        nesting=True, force=True,
    )
    # Without nesting the task ends "WARNINGS: 1" ("Systemd 257 detected. You may need
    # to enable nesting."), which _finished refuses: FreeSDN creates with it now.
    await _finished(px, made)

    async def config(node: str = HOME, vmid: int = ct) -> dict[str, Any]:
        got = await px.get_container_config(node, vmid)
        assert got.success, got.error
        return got.data

    async def status(node: str) -> str:
        got = await px.get_container_status(node, ct)
        assert got.success, got.error
        return got.data.status

    made_config = await config()
    assert made_config["hostname"] == NAME
    assert made_config["rootfs"].startswith(f"{DISK}:vm-{ct}-disk-")
    assert "password" not in made_config
    assert "nesting=1" in made_config.get("features", "").split(",")

    await _finished(px, await px.update_container_config(HOME, ct, {"tags": "fsdn-a"}, force=True))
    assert (await config()).get("tags") == "fsdn-a"
    await _finished(
        px,
        await px.create_snapshot(HOME, ct, "fsdn_snap", "fsdn cassette", "lxc", force=True),
    )
    snaps = await px.get_snapshots(HOME, ct, "lxc")
    assert snaps.success, snaps.error
    assert "fsdn_snap" in [s.name for s in snaps.data]
    await _finished(px, await px.update_container_config(HOME, ct, {"tags": "fsdn-b"}, force=True))
    await _finished(px, await px.rollback_snapshot(HOME, ct, "fsdn_snap", "lxc", force=True))
    assert (await config()).get("tags") == "fsdn-a"
    await _finished(px, await px.delete_snapshot(HOME, ct, "fsdn_snap", "lxc", force=True))
    snaps = await px.get_snapshots(HOME, ct, "lxc")
    assert snaps.success, snaps.error
    assert "fsdn_snap" not in [s.name for s in snaps.data]

    await _finished(px, await px.start_container(HOME, ct, force=True))
    assert await status(HOME) == "running"
    await _finished(px, await px.stop_container(HOME, ct, force=True))
    assert await status(HOME) == "stopped"
    await _finished(px, await px.migrate_container(HOME, ct, AWAY, force=True))
    assert (await _guests(px))[ct].node == AWAY
    await _finished(px, await px.migrate_container(AWAY, ct, HOME, force=True))
    assert (await _guests(px))[ct].node == HOME

    made = await px.clone_container(
        HOME, ct, copy, hostname=NAME, target=AWAY, full=True, storage=DISK, force=True
    )
    await _finished(px, made)
    copied = await config(AWAY, copy)
    assert copied["hostname"] == NAME
    assert copied["rootfs"].startswith(f"{DISK}:vm-{copy}-disk-")
    await _finished(px, await px.delete_vm(AWAY, copy, "lxc", force=True))
    await _finished(px, await px.delete_vm(HOME, ct, "lxc", force=True))
    guests = await _guests(px)
    assert ct not in guests and copy not in guests


HA_RULE = "fsdn-cassette-pref"


async def _ha_resources(px: Any) -> dict[str, Any]:
    got = await px.get_ha_resources()
    assert got.success, got.error
    return {r.sid: r for r in got.data}


async def _ha_rules(px: Any) -> dict[str, Any]:
    got = await px.get_ha_rules()
    assert got.success, got.error
    return {r.rule: r for r in got.data}


async def ha_lifecycle(px: Any) -> None:
    """HA on Proxmox VE 9: a stopped VM put under HA with requested state ``stopped``
    (nothing starts), a node-affinity rule for it created, changed (strict, disabled, the
    comment removed) and deleted, the VM taken out of HA and deleted. The rule stays
    disabled while it is strict, so HA never moves the VM; the lab's own HA guests and
    rule are not touched."""
    vmid, sid = 9908, "vm:9908"
    leftover = (await _ha_rules(px)).get(HA_RULE)
    if leftover is not None:
        assert leftover.resources == [sid], "the rule is not this test's"
        assert (await px.delete_ha_rule(HA_RULE, force=True)).success
    if sid in await _ha_resources(px):
        assert (await _guests(px))[vmid].name == NAME, "the HA guest is not this test's"
        assert (await px.delete_ha_resource(sid, force=True)).success
    await _absent(px, vmid)
    await _create(px, vmid)

    made = await px.create_ha_resource(sid, state="stopped", comment="fsdn cassette", force=True)
    assert made.success and made.data is None, made.error
    assert (await _ha_resources(px))[sid].state == "stopped"

    nodes = [{"node": HOME, "priority": 2}, {"node": AWAY, "priority": 1}]
    made = await px.create_ha_rule(
        HA_RULE, "node-affinity", [sid], nodes, comment="fsdn cassette", force=True
    )
    assert made.success and made.data is None, made.error
    rule = (await _ha_rules(px))[HA_RULE]
    assert rule.type == "node-affinity" and rule.resources == [sid]
    assert sorted((n.node, n.priority) for n in rule.nodes) == [(HOME, 2), (AWAY, 1)]
    assert not rule.strict and not rule.disabled and rule.comment == "fsdn cassette"

    changed = await px.update_ha_rule(
        HA_RULE, "node-affinity", [sid], [{"node": AWAY, "priority": None}],
        strict=True, disabled=True, force=True,
    )
    assert changed.success and changed.data is None, changed.error
    rule = (await _ha_rules(px))[HA_RULE]
    assert [(n.node, n.priority) for n in rule.nodes] == [(AWAY, None)]
    assert rule.strict and rule.disabled and rule.comment == ""

    assert (await px.delete_ha_rule(HA_RULE, force=True)).success
    assert HA_RULE not in await _ha_rules(px)
    assert (await px.delete_ha_resource(sid, force=True)).success
    assert sid not in await _ha_resources(px)
    assert (await _guests(px))[vmid].node == HOME
    await _delete(px, HOME, vmid)


FW_COMMENT = "fsdn cassette"


async def _fw(px: Any, target: dict[str, Any]) -> dict[str, Any]:
    """The firewall configuration as the review reads it: rules, options, native digests."""
    got = await px.get_firewall_configuration(target)
    assert got.success, got.error
    rules, options = got.data["rules"], got.data["options"]
    assert [r["pos"] for r in rules] == list(range(len(rules)))
    digests = {r["digest"] for r in rules}
    assert len(digests) <= 1
    return {
        "rules": rules,
        "options": options,
        "rules_digest": next(iter(digests), None),
        "options_digest": options["digest"],
    }


async def _fw_write(
    px: Any, target: dict[str, Any], action: str, data: dict[str, Any], pos: int | None = None
) -> None:
    """One write as ``hypervisor_firewall_operations.apply_firewall`` sends it: Proxmox
    answers null (anything else is an unverified acknowledgement there)."""
    got = await px.apply_firewall_operation(target, action, data, pos, force=True)
    assert got.success and got.data is None, (action, got.error, got.data)


async def _fw_rule_roundtrip(px: Any, target: dict[str, Any]) -> None:
    """A disabled rule created and deleted where the firewall is off (cluster, node)."""
    before = await _fw(px, target)
    for row in reversed(before["rules"]):  # an interrupted recording's own rule only
        if row.get("comment") == FW_COMMENT:
            await _fw_write(px, target, "delete", {"digest": before["rules_digest"]}, row["pos"])
            before = await _fw(px, target)
    assert not any(r.get("comment") == FW_COMMENT for r in before["rules"])
    rule = {"action": "ACCEPT", "type": "in", "enable": 0, "proto": "tcp", "dport": "8006"}
    await _fw_write(px, target, "create", {**rule, "comment": FW_COMMENT})
    made = await _fw(px, target)
    assert len(made["rules"]) == len(before["rules"]) + 1
    top = made["rules"][0]  # Proxmox inserts a new rule at position 0
    assert (top["comment"], top["enable"], top["dport"]) == (FW_COMMENT, 0, "8006")
    await _fw_write(px, target, "delete", {"digest": made["rules_digest"]}, 0)
    after = await _fw(px, target)
    assert [r["comment"] for r in after["rules"]] == [r["comment"] for r in before["rules"]]


async def firewall_lifecycle(px: Any) -> None:
    """The reviewed firewall writes: on a stopped VM without an OS its firewall options
    (enabled, inbound DROP), two rules created (each at the top), the older one changed
    and moved back to the top, both deleted, the options back to off; then a disabled rule
    created and deleted at cluster and at node level. Every write but a create carries
    Proxmox's digest from the read before it, as the applier sends it."""
    vmid = 9909
    guest = {"scope": "guest", "node": HOME, "vm_type": "qemu", "vmid": vmid}
    await _absent(px, vmid)
    await _create(px, vmid)

    for target, needed in (
        (guest, ("VM.Audit", "VM.Config.Network")),
        ({"scope": "cluster"}, ("Sys.Audit", "Sys.Modify")),
        ({"scope": "node", "node": AWAY}, ("Sys.Audit", "Sys.Modify")),
    ):
        granted = await px.get_firewall_permissions(target)
        assert granted.success, granted.error
        assert has_privileges(granted.data, *needed), target["scope"]

    fw = await _fw(px, guest)
    assert fw["rules"] == [] and fw["rules_digest"] is None
    await _fw_write(
        px, guest, "options", {"enable": 1, "policy_in": "DROP", "digest": fw["options_digest"]}
    )
    fw = await _fw(px, guest)
    assert (fw["options"]["enable"], fw["options"]["policy_in"]) == (1, "DROP")

    a = {"action": "ACCEPT", "type": "in", "enable": 1, "proto": "tcp", "dport": "22"}
    b = {"action": "DROP", "type": "in", "enable": 0, "source": "192.0.2.0/24"}
    await _fw_write(px, guest, "create", {**a, "comment": "fsdn cassette a"})
    await _fw_write(px, guest, "create", {**b, "comment": "fsdn cassette b"})
    fw = await _fw(px, guest)
    assert [r["comment"] for r in fw["rules"]] == ["fsdn cassette b", "fsdn cassette a"]
    assert fw["rules"][0]["source"] == "192.0.2.0/24" and fw["rules"][0]["enable"] == 0

    edited = {**a, "dport": "443", "comment": "fsdn cassette a, edited"}
    await _fw_write(px, guest, "update", {**edited, "digest": fw["rules_digest"]}, 1)
    fw = await _fw(px, guest)
    row = fw["rules"][1]
    assert (row["dport"], row["comment"], row["proto"]) == ("443", edited["comment"], "tcp")

    await _fw_write(px, guest, "move", {"moveto": 0, "digest": fw["rules_digest"]}, 1)
    fw = await _fw(px, guest)
    assert [r["comment"] for r in fw["rules"]] == [edited["comment"], "fsdn cassette b"]

    stale = fw["rules_digest"]
    await _fw_write(px, guest, "delete", {"digest": stale}, 0)
    refused = await px.apply_firewall_operation(guest, "delete", {"digest": stale}, 0, force=True)
    # Proxmox's digest check: the list changed since that read, so nothing is deleted
    assert not refused.success and refused.error == CHANGED_SINCE_READ, refused.error
    fw = await _fw(px, guest)
    assert [r["comment"] for r in fw["rules"]] == ["fsdn cassette b"]
    await _fw_write(px, guest, "delete", {"digest": fw["rules_digest"]}, 0)
    fw = await _fw(px, guest)
    assert fw["rules"] == []
    await _fw_write(px, guest, "options", {"enable": 0, "digest": fw["options_digest"]})
    assert (await _fw(px, guest))["options"]["enable"] == 0

    await _fw_rule_roundtrip(px, {"scope": "cluster"})
    await _fw_rule_roundtrip(px, {"scope": "node", "node": AWAY})
    await _delete(px, HOME, vmid)


BACKUP_JOB = "fsdn-cassette-job"


async def _backup_jobs(px: Any) -> dict[str, dict[str, Any]]:
    got = await px.get_backup_job_configuration()
    assert got.success, got.error
    return {job["id"]: job for job in got.data}


async def backup_job_lifecycle(px: Any) -> None:
    """The reviewed backup-job writes as ``apply_backup_job`` sends them: the review read
    (privileges, cluster, guests, storage and its status, vzdump defaults), a DISABLED job
    for VM 201 created under FreeSDN's own ID with keep-all retention, its schedule, mode
    and compression changed (still disabled), then deleted. It never runs; the lab has no
    other backup job and none is touched."""
    if BACKUP_JOB in await _backup_jobs(px):  # an interrupted recording's own job
        assert (await px.apply_reviewed_backup_job("delete", BACKUP_JOB, {}, force=True)).success
    review = await px.get_backup_job_review_state(HOME, BACKUPS, [201])
    assert review.success, review.error
    paths = {"/", f"/nodes/{HOME}", f"/storage/{BACKUPS}", "/vms/201"}
    assert set(review.data["permissions"]) == paths
    assert {"cluster", "guests", "storage", "status", "defaults"} <= set(review.data)

    settings = {
        "storage": BACKUPS, "node": HOME, "schedule": "sun 03:00", "vmid": "201",
        "mode": "snapshot", "compress": "zstd", "enabled": False,
    }
    made = await px.apply_reviewed_backup_job("create", BACKUP_JOB, settings, force=True)
    assert made.success and made.data is None, made.error
    job = (await _backup_jobs(px))[BACKUP_JOB]
    assert (job["schedule"], job["vmid"], job["storage"], job["node"]) == (
        "sun 03:00", "201", BACKUPS, HOME
    )
    assert int(job["enabled"]) == 0 and job["prune-backups"] == {"keep-all": 1}

    changed = {**settings, "schedule": "sat 04:30", "mode": "stop", "compress": "lzo"}
    made = await px.apply_reviewed_backup_job("update", BACKUP_JOB, changed, force=True)
    assert made.success and made.data is None, made.error
    job = (await _backup_jobs(px))[BACKUP_JOB]
    assert (job["schedule"], job["mode"], job["compress"]) == ("sat 04:30", "stop", "lzo")
    assert int(job["enabled"]) == 0 and job["prune-backups"] == {"keep-all": 1}

    gone = await px.apply_reviewed_backup_job("delete", BACKUP_JOB, {}, force=True)
    assert gone.success and gone.data is None, gone.error
    assert BACKUP_JOB not in await _backup_jobs(px)


ISO = "fsdn-cassette.iso"


async def _stopped(px: Any, result: Any) -> str:
    """The exit status of the Proxmox task a write answered with, once it stops."""
    assert result.success, result.error
    upid = result.data
    assert isinstance(upid, str) and upid.startswith("UPID:"), upid
    node = upid.split(":")[1]
    for _ in range(900):
        got = await px.get_task_status(node, upid)
        assert got.success, got.error
        if got.data.status == "stopped":
            return str(got.data.exitstatus)
        if recording_enabled():
            await asyncio.sleep(1)
    raise AssertionError("task did not finish")


async def _isos(px: Any) -> dict[str, Any]:
    got = await px.get_storage_operation_state(HOME, BACKUPS)
    assert got.success, got.error
    return {v["volid"]: v for v in got.data["content"] if v.get("content") == "iso"}


async def storage_upload_lifecycle(px: Any) -> None:
    """The reviewed storage writes as ``apply_storage`` sends them: the review read, a
    16 KiB file (not a bootable image; nothing uses it) uploaded to the node's ``local``
    storage as an ISO with its SHA-256, which Proxmox verifies before keeping it; read
    back with its size; an upload whose checksum does not match ends in a failed task and
    keeps nothing; the ISO deleted (a task too) and gone."""
    volid, bad = f"{BACKUPS}:iso/{ISO}", f"{BACKUPS}:iso/fsdn-cassette-bad.iso"
    for leftover in (volid, bad):  # an interrupted recording's own files
        if leftover in await _isos(px):
            await _finished(px, await px.delete_storage_volume(HOME, BACKUPS, leftover, force=True))
    state = await px.get_storage_operation_state(HOME, BACKUPS)
    assert state.success, state.error
    assert "iso" in state.data["config"]["content"].split(",")
    assert {"/", f"/storage/{BACKUPS}"} == set(state.data["permissions"])

    data = bytes(range(256)) * 64
    with tempfile.TemporaryFile() as handle:
        handle.write(data)
        handle.seek(0)
        sent = await px.upload_verified_storage_file(
            HOME, BACKUPS, ISO, "iso", handle, hashlib.sha256(data).hexdigest(), force=True
        )
    assert await _stopped(px, sent) == "OK"
    iso = (await _isos(px))[volid]
    assert iso["size"] == len(data) and iso["format"] == "iso"

    with tempfile.TemporaryFile() as handle:
        handle.write(data)
        handle.seek(0)
        wrong = await px.upload_verified_storage_file(
            HOME, BACKUPS, "fsdn-cassette-bad.iso", "iso", handle, "0" * 64, force=True
        )
    status = await _stopped(px, wrong)
    assert status != "OK" and "checksum" in status, status
    assert bad not in await _isos(px)

    gone = await px.delete_storage_volume(HOME, BACKUPS, volid, force=True)
    await _finished(px, gone)
    assert volid not in await _isos(px)


async def task_stop_lifecycle(px: Any) -> None:
    """A reviewed task stop as ``apply_task_stop`` sends it: a VM without an OS ignores an
    ACPI shutdown, so Proxmox's ``qmshutdown`` task keeps waiting for it (about a minute);
    the review reads the task running and the node's Sys.Audit and Sys.Modify; the task
    stopped (Proxmox answers null), read back stopped and not ``OK``; the VM still running,
    then stopped and deleted."""
    vmid = 9910
    await _absent(px, vmid)
    await _create(px, vmid)
    await _finished(px, await px.start_vm(HOME, vmid, force=True))
    sent = await px.shutdown_vm(HOME, vmid, force=True)
    assert sent.success, sent.error
    upid = sent.data["upid"]
    assert isinstance(upid, str) and upid.split(":")[1] == HOME, upid
    running = await px.get_task_status(HOME, upid)
    assert running.success, running.error
    assert (running.data.status, running.data.task_type) == ("running", "qmshutdown")
    privileges = await px.get_task_control_permissions(HOME)
    assert privileges.success, privileges.error
    assert has_privileges(privileges.data, "Sys.Audit", "Sys.Modify")

    stopped = await px.stop_task(HOME, upid, force=True)
    assert stopped.success and stopped.data is None, (stopped.error, stopped.data)
    for _ in range(60):
        got = await px.get_task_status(HOME, upid)
        assert got.success, got.error
        if got.data.status == "stopped":
            break
        if recording_enabled():
            await asyncio.sleep(1)
    assert got.data.status == "stopped" and got.data.exitstatus != "OK", got.data.exitstatus
    vm = await px.get_vm_status(HOME, vmid)
    assert vm.success and vm.data.status == "running"
    await _finished(px, await px.stop_vm(HOME, vmid, force=True))
    await _delete(px, HOME, vmid)


async def _until(check: Callable[[], Awaitable[bool]], what: str, limit: int = 600) -> None:
    """Read until ``check`` holds: a recording waits 2 s between reads, a replay serves the
    recorded answers in order."""
    for _ in range(limit):
        if await check():
            return
        if recording_enabled():
            await asyncio.sleep(2)
    raise AssertionError(what)


async def backup_prune_lifecycle(px: Any) -> None:
    """The staged prune as ``proxmox.backup.prune`` applies it: the keep options go as
    Proxmox's one ``prune-backups`` property (sent as loose parameters, Proxmox refused
    every prune). Three backups of a VM without an OS to the node's ``local``; a keep
    value of 0 refused before anything is sent (Proxmox reads 0 as not set); Proxmox's dry
    run with ``keep_last=1`` for that guest marks the newest kept and the two older
    removed; the prune with the same options deletes exactly those two; the last archive
    and the VM deleted."""
    vmid = 9911
    await _absent(px, vmid)
    await _create(px, vmid)

    async def archives() -> list[str]:  # vzdump names sort by their time
        got = await px.get_storage_content(HOME, BACKUPS, "backup", vmid=vmid)
        assert got.success, got.error
        return sorted(row["volid"] for row in got.data)

    for volid in await archives():  # an interrupted recording's archives of this guest
        await _finished(px, await px.delete_storage_volume(HOME, BACKUPS, volid, force=True))
    for n in range(3):
        if n and recording_enabled():
            await asyncio.sleep(2)  # an archive's name carries its second
        await _finished(px, await px.run_backup(HOME, vmid, BACKUPS, force=True))
    made = await archives()
    assert len(made) == 3, made

    zero = await px.prune_backups(HOME, BACKUPS, keep_last=0, vmid=vmid, force=True)
    assert not zero.success
    preview = await px.get_storage_prune_backups(HOME, BACKUPS, vmid, keep_last=1)
    assert preview.success, preview.error
    marks = {row["volid"]: row["mark"] for row in preview.data}
    assert marks == {made[0]: "remove", made[1]: "remove", made[2]: "keep"}, marks

    await _finished(px, await px.prune_backups(HOME, BACKUPS, keep_last=1, vmid=vmid, force=True))
    assert await archives() == [made[2]]
    await _finished(px, await px.delete_storage_volume(HOME, BACKUPS, made[2], force=True))
    assert await archives() == []
    await _delete(px, HOME, vmid)


def _node_power_recording_allowed() -> None:
    if recording_enabled() and os.environ.get("FREESDN_RECORD_NODE_POWER") != "1":
        pytest.skip("recording a node reboot or shutdown needs FREESDN_RECORD_NODE_POWER=1")


async def _node(px: Any, node: str) -> tuple[str | None, bool]:
    """The node's state in Proxmox's cluster status, and whether the cluster is quorate."""
    got = await px.get_cluster_status()
    assert got.success, got.error
    state = next((n.status for n in got.data.nodes if n.node == node), None)
    return state, got.data.quorate


async def _uptime(px: Any, node: str) -> int:
    got = await px.get_nodes()
    assert got.success, got.error
    row = next(n for n in got.data if n.node == node)
    return row.uptime if row.status == "online" else 0


async def _powerable(px: Any, node: str) -> None:
    """A node to power: not the one the API connects through, the whole cluster online and
    quorate, and no guest running on it."""
    assert node != HOME
    got = await px.get_cluster_status()
    assert got.success, got.error
    assert got.data.quorate and {n.status for n in got.data.nodes} == {"online"}
    running = [
        v.vmid for v in (await _guests(px)).values() if v.node == node and v.status == "running"
    ]
    assert running == [], running


async def node_reboot(px: Any) -> None:
    """``node.reboot`` as the reviewed cluster operation applies it (confirmed, force):
    refused by the adapter without either (nothing sent); Proxmox answers null; the node
    leaves the cluster, which stays quorate (two of three), and comes back with an uptime
    shorter than before."""
    _node_power_recording_allowed()
    node = "pve3"
    await _powerable(px, node)
    before = await _uptime(px, node)
    with pytest.raises(AdapterConfirmationRequiredError):
        await px.reboot_node(node)
    sent = await px.reboot_node(node, confirmed=True, force=True)
    assert sent.success and sent.data is None, (sent.error, sent.data)

    async def gone() -> bool:
        return (await _node(px, node)) == ("offline", True)

    async def back() -> bool:
        if (await _node(px, node))[0] != "online":
            return False
        return 0 < await _uptime(px, node) < before

    await _until(gone, f"{node} did not leave the cluster")
    await _until(back, f"{node} did not come back rebooted")


async def node_shutdown(px: Any) -> None:
    """``node.shutdown`` as the reviewed cluster operation applies it (confirmed, force):
    refused by the adapter without either; Proxmox answers null; the node leaves the
    cluster, which stays quorate. Nothing brings it back (a recording starts its VM on h4
    after)."""
    _node_power_recording_allowed()
    node = AWAY
    await _powerable(px, node)
    with pytest.raises(AdapterConfirmationRequiredError):
        await px.shutdown_node(node)
    sent = await px.shutdown_node(node, confirmed=True, force=True)
    assert sent.success and sent.data is None, (sent.error, sent.data)

    async def gone() -> bool:
        return (await _node(px, node)) == ("offline", True)

    await _until(gone, f"{node} did not leave the cluster")
    nodes = await px.get_nodes()
    assert nodes.success, nodes.error
    assert {n.node: n.status for n in nodes.data}[node] == "offline"


# A throwaway self-signed EC certificate for the recording (CN pve2.fsdn-cassette, SAN
# pve2, valid 30 days from 2026-12-08). Its key was only in the recorder's environment
# (FREESDN_RECORD_CERT_KEY) and the cassette keeps it redacted (tests/fixtures_harness), so
# a replay sends a stand-in key. Re-recording needs a new pair: put its certificate here.
CASSETTE_CERT = """-----BEGIN CERTIFICATE-----
MIIBoTCCAUegAwIBAgIUOttxadhaRtt0UiDXTjucyBt6iAUwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwScHZlMi5mc2RuLWNhc3NldHRlMB4XDTI2MTIwODA5MTgwOVoX
DTI3MDEwNzA5MTgwOVowHTEbMBkGA1UEAwwScHZlMi5mc2RuLWNhc3NldHRlMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfM3w1q9WOfKlJoiD+Qn+L+7kCgFbld89
v9FjQAMTvpGiFpc0VGlGAaIUA4J3Esc8V782dNuJh7hnvWUhSeM456NlMGMwDAYD
VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
DwYDVR0RBAgwBoIEcHZlMjAdBgNVHQ4EFgQUF4iiU8n+lqVnQ5XyU36fHNgmCgEw
CgYIKoZIzj0EAwIDSAAwRQIhAOecSsRLPBmghWddN6LlBprOW6AjAWDNxU6UndXS
yImfAiAPhYTY5MXKLsm2loneYjYsMKgTdl8xnSbUnRAht1tyYA==
-----END CERTIFICATE-----
"""


def _fingerprint(pem: str) -> str:
    body = "".join(pem.strip().splitlines()[1:-1])
    return hashlib.sha256(base64.b64decode(body)).hexdigest()


def _cert_key() -> str:
    if not recording_enabled():
        return "-----BEGIN PRIVATE KEY-----\nreplay\n-----END PRIVATE KEY-----\n"
    key = os.environ.get("FREESDN_RECORD_CERT_KEY", "").strip()
    if not key.startswith("-----BEGIN PRIVATE KEY-----"):  # never shows the value
        raise AssertionError("FREESDN_RECORD_CERT_KEY must hold the certificate's PEM key")
    return key + "\n"


async def certificate_lifecycle(px: Any) -> None:
    """The reviewed certificate writes as ``hypervisor_certificates`` applies them, on pve2
    (not the node the API connects through, whose pveproxy the restart would cut): the
    node without a custom certificate; ``CASSETTE_CERT`` uploaded with a pveproxy restart,
    Proxmox answering with its fingerprint (the applier's acknowledgement) and listing it
    on the node; a replacement upload with ``overwrite`` (Proxmox's ``force``; FreeSDN's
    review refuses an upload over a custom certificate without it, so Proxmox's own 500
    for that is never sent); the custom certificate deleted with a restart (Proxmox
    answers null) and gone, Proxmox's own served again.

    After a certificate change the proxying node answers 596 for pve2 for up to a minute
    and the request never reaches pve2 (seen recording): pveproxy restarts a few seconds
    after it answers, and each of the proxying node's pveproxy workers reloads the cluster's
    node fingerprints at most once a minute after a mismatch. A recording waits that out
    before the next request; FreeSDN itself ends such a change "unknown,
    certificate_endpoint_requires_manual_verification" (pve2 is not its endpoint)."""
    node, mine = AWAY, _fingerprint(CASSETTE_CERT)

    async def custom() -> str | None:
        """The custom certificate's fingerprint; "" while the node does not answer."""
        got = await px.get_node_certificates(node)
        if not got.success:  # pveproxy restarting
            return ""
        rows = {row.get("filename"): row for row in got.data}
        row = rows.get("pveproxy-ssl.pem")
        return None if row is None else str(row.get("fingerprint", "")).replace(":", "").lower()

    async def restarted() -> None:
        if recording_enabled():
            await asyncio.sleep(65)

    async def uploaded() -> bool:
        return await custom() == mine

    async def own_again() -> bool:
        return await custom() is None

    async def removed() -> None:
        gone = await px.delete_custom_certificate(node, restart=True, force=True)
        assert gone.success and gone.data is None, (gone.error, gone.data)
        await restarted()
        await _until(own_again, "the custom certificate is still on the node")

    def acknowledged(sent: Any) -> bool:
        data = sent.data if isinstance(sent.data, dict) else {}
        return str(data.get("fingerprint", "")).replace(":", "").lower() == mine

    leftover = await custom()
    if leftover:  # an interrupted recording's own certificate, nobody else's
        assert leftover == mine, f"{node} has a custom certificate that is not this test's"
        await removed()
    assert await custom() is None

    try:
        sent = await px.upload_custom_certificate(
            node, CASSETTE_CERT, _cert_key(), restart=True, force=True
        )
        assert sent.success and acknowledged(sent), sent.error
        await restarted()
        await _until(uploaded, "the uploaded certificate is not on the node")
        again = await px.upload_custom_certificate(
            node, CASSETTE_CERT, _cert_key(), overwrite=True, force=True
        )
        assert again.success and acknowledged(again), again.error
        assert await custom() == mine
    except BaseException:
        if recording_enabled():  # never leave the throwaway certificate on the node
            await removed()
        raise
    await removed()


async def cloudinit_lifecycle(px: Any) -> None:
    """The guest drawer's cloud-init settings: set, read back, an emptied field removed."""
    vmid = 9912
    await _absent(px, vmid)
    await _create(px, vmid)

    async def config() -> dict[str, Any]:
        got = await px.get_vm_config(HOME, vmid)
        assert got.success, got.error
        return dict(got.data)

    async def update(values: dict[str, str]) -> None:
        got = await px.update_guest_cloudinit(HOME, vmid, values, force=True)
        assert got.success, got.error

    await update(
        {
            "ciuser": "fsdn",
            "nameserver": "192.0.2.53",
            "searchdomain": "fsdn-cassette.invalid",
            "ipconfig0": "ip=dhcp",
        }
    )
    cfg = await config()
    assert (cfg["ciuser"], cfg["nameserver"], cfg["searchdomain"], cfg["ipconfig0"]) == (
        "fsdn",
        "192.0.2.53",
        "fsdn-cassette.invalid",
        "ip=dhcp",
    )
    # Proxmox lists the settings as rows; the drawer gets one value each (it got none).
    shown = await px.get_guest_cloudinit(HOME, vmid)
    assert shown.success, shown.error
    assert {k: shown.data.get(k) for k in ("ciuser", "nameserver", "searchdomain")} == {
        "ciuser": "fsdn",
        "nameserver": "192.0.2.53",
        "searchdomain": "fsdn-cassette.invalid",
    }

    # An emptied field is removed from the guest's config (the drawer could not clear one:
    # it left the field out, and the old value stayed while the page said saved).
    await update({"nameserver": "", "searchdomain": "", "ciuser": "fsdn2"})
    cfg = await config()
    assert "nameserver" not in cfg and "searchdomain" not in cfg
    assert (cfg["ciuser"], cfg["ipconfig0"]) == ("fsdn2", "ip=dhcp")
    await update({"nameserver": ""})  # removing what is not set changes nothing
    assert "nameserver" not in await config()
    await _delete(px, HOME, vmid)


async def cloudinit_address(px: Any) -> None:
    """E1067: a new address saved alone keeps the gateway and the IPv6 part of the guest,
    which is read before the write. An address that did not change is not written.
    E1090: the write carries the digest of that read, and an older one is refused."""
    vmid = 9912
    await _absent(px, vmid)
    await _create(px, vmid)

    async def save(value: str) -> str:
        got = await px.update_cloudinit_settings(HOME, vmid, {"ipconfig0": value}, force=True)
        assert got.success, got.error
        read = await px.get_vm_config(HOME, vmid)
        assert read.success, read.error
        return str(read.data["ipconfig0"])

    rest = "gw=192.0.2.1,ip6=2001:db8::10/64,gw6=2001:db8::1"
    whole = await save(f"ip=192.0.2.10/24,{rest}")
    assert set(whole.split(",")) == {"ip=192.0.2.10/24", *rest.split(",")}
    moved = await save("ip=192.0.2.11/24")
    assert set(moved.split(",")) == {"ip=192.0.2.11/24", *rest.split(",")}
    assert await save("ip=192.0.2.11/24") == moved
    leased = await save("ip=dhcp")
    assert set(leased.split(",")) == {"ip=dhcp", "ip6=2001:db8::10/64", "gw6=2001:db8::1"}
    stale = {"ipconfig0": "ip=192.0.2.12/24", "digest": "0" * 40}
    refused = await px.update_guest_cloudinit(HOME, vmid, stale, force=True)
    assert (refused.success, refused.error) == (False, CHANGED_SINCE_READ)
    unchanged = await px.get_vm_config(HOME, vmid)
    assert unchanged.success, unchanged.error
    assert unchanged.data["ipconfig0"] == leased
    await _delete(px, HOME, vmid)


SCENARIOS: list[tuple[str, Scenario]] = [
    ("config_and_snapshots", config_and_snapshots),
    ("power_and_migrate", power_and_migrate),
    ("clone_backup_restore", clone_backup_restore),
    ("container_lifecycle", container_lifecycle),
    ("ha_lifecycle", ha_lifecycle),
    ("firewall_lifecycle", firewall_lifecycle),
    ("backup_job_lifecycle", backup_job_lifecycle),
    ("storage_upload_lifecycle", storage_upload_lifecycle),
    ("task_stop_lifecycle", task_stop_lifecycle),
    ("backup_prune_lifecycle", backup_prune_lifecycle),
    ("certificate_lifecycle", certificate_lifecycle),
    ("cloudinit_lifecycle", cloudinit_lifecycle),
    ("cloudinit_address", cloudinit_address),
    ("node_reboot", node_reboot),
    ("node_shutdown", node_shutdown),  # last: it leaves pve2 off when recorded
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_write_lifecycle_replays(name: str, scenario: Scenario) -> None:
    require_lab_write_target()
    with use_cassette(f"proxmox/write_{name}", verify_ssl=False):
        px = await cassette_adapter(
            "proxmox",
            host="proxmox.invalid",
            username="replay@pam!replay",
            password="replay",
            port=8006,
            use_ssl=True,
            verify_ssl=False,
        )
        async with px:
            with apply_window():
                await scenario(px)
