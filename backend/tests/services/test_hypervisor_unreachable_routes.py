# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""No hypervisor route answers 500 because of its Proxmox host (E432).

Eight routes caught every error themselves, so a host that was down or refused the login
read as a fault of FreeSDN ("Failed to fetch cluster status"), and so did an unknown
controller. Every route of the module is asked here, through HTTP, the real services and
real rows; only the host is a fake.
"""

import re
from typing import get_type_hints
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute

from app.adapters.exceptions import AdapterAuthenticationError, AdapterConnectionError
from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.core.config import settings
from app.core.dependencies import get_current_active_user
from app.core.middleware import setup_exception_handlers
from app.modules.hypervisor import api
from app.modules.hypervisor.schemas import ReviewedGuestIntent
from app.services.adapter_proxmox_container import GatewayProxmoxContainerService
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService, build_proxmox_adapter
from tests.adapters.test_proxmox_write_outcomes import connected
from tests.services.test_hypervisor_certificates import material
from tests.services.test_hypervisor_power import power as power

ISO = "local:iso/old.iso"
PATH = {
    "node": "pve1",
    "vm_type": "qemu",
    "vmid": "101",
    "snapname": "before",
    "storage": "local",
    "volume": ISO,
    "upid": "UPID:pve1:00001234:00ABCDEF:6B1A374C:qmstart:101:root@pam:",
    "sid": "vm:101",
    "group": "g1",
    "rule": "r1",
    "job_id": "nightly",
    "pid": "42",
    "replication_id": "101-0",
}
QUERY = {
    "delete_snapshot": {"request_id": str(uuid4()), "force": "true", "confirmed": "true"},
    "rollback_snapshot": {"confirmed": "true"},
    "agent_exec": {"confirmed": "true"},
    "agent_file_write": {"confirmed": "true"},
    "get_disk_smart": {"disk": "/dev/sda"},
    "review_cluster_operation": {"action": "node.reboot", "target": "pve1"},
}
JOB = {"storage": "local", "node": "pve1", "schedule": "01:00", "vmid": "101"}
FIREWALL = {"target": {"scope": "cluster"}, "action": "delete", "pos": 0}
RULE = {"rule": "r1", "type": "resource-affinity", "resources": ["vm:101", "vm:102"]}
REMOTE = {
    "target_host": "192.0.2.9",
    "target_user": "root@pam!move",
    "target_token": "11111111-2222-3333-4444-555555555555",
    "target_storage": "local",
    "target_bridge": "1",
}
# What each write asks for, besides the request id, digest and confirmations.
BODY = {
    "preflight_preview": {
        "feature": "proxmox.vm.destroy",
        "operation": "delete",
        "payload": {"node": "pve1", "vmid": 101},
    },
    "vm_action": {"action": "start"},
    "create_snapshot": {"snapname": "before"},
    "run_backup": {"storage": "local"},
    "clone_vm": {"newid": 201},
    "migrate_vm": {"target": "pve2"},
    "resize_disk": {"disk": "scsi0", "size": "+1G", "current_size_bytes": 1024},
    "update_config": {"name": "web"},
    "review_storage_operation": {"action": "delete", "volume": ISO},
    "delete_storage_volume": {"action": "delete", "volume": ISO},
    "create_vm": {"vmid": 201, "node": "pve1"},
    "create_container": {
        "vmid": 201,
        "node": "pve1",
        "ostemplate": "local:vztmpl/debian-12.tar.zst",
    },
    "delete_custom_certificate": {"action": "delete"},
    "renew_node_acme_certificate": {"action": "renew"},
    "review_node_certificate": {"action": "delete"},
    "create_ha_resource": {"sid": "vm:101"},
    "create_ha_group": {"group": "g1", "nodes": "pve1"},
    "create_ha_rule": RULE,
    "update_ha_rule": RULE,
    "review_backup_job": {"action": "delete", "job_id": "nightly"},
    "create_backup_job": {"action": "create", "job_id": "nightly", "settings": JOB},
    "update_backup_job": {"action": "update", "job_id": "nightly", "settings": JOB},
    "delete_backup_job": {"action": "delete", "job_id": "nightly"},
    "remote_migrate_vm": REMOTE,
    "remote_migrate_container": REMOTE,
    "agent_exec": {"command": "hostname"},
    "agent_file_read": {"file": "/etc/hostname"},
    "agent_file_write": {"file": "/tmp/x", "content": "x"},
    "restore_backup": {
        "archive": "local:backup/vzdump-qemu-101-2026_01_01-00_00_00.vma.zst",
        "vmid": 101,
        "node": "pve1",
        "vm_type": "qemu",
    },
    "update_cloudinit": {"ciuser": "admin"},
    "evaluate_hysteresis": {"current_value": 1, "threshold": 2, "operator": "gt"},
    "review_firewall_operation": FIREWALL,
    "submit_firewall_operation": FIREWALL,
}


def _targets(**extra):
    return [{"request_id": str(uuid4()), "node": "pve1", "vm_type": "qemu", "vmid": 101, **extra}]


def _request(route, controller):
    """The arguments of a call this route accepts."""
    name = route.endpoint.__name__
    values = {**PATH, "controller_id": str(controller)}
    url = re.sub(r"\{(\w+)(?::\w+)?\}", lambda m: values[m[1]], route.path)
    asked = {"method": min(route.methods), "url": f"/hypervisor{url}", "params": QUERY.get(name)}
    intent = {"request_id": str(uuid4()), "force": True, "confirmed": True}
    if name == "upload_to_storage":
        return asked | {
            "data": {**intent, "content": "iso", "size": "3", "expected_digest": "a" * 64},
            "files": {"file": ("new.iso", b"iso", "application/octet-stream")},
        }
    hints = get_type_hints(route.endpoint)
    model = hints.get("body") or hints.get("request")
    if model is None:
        return asked
    intent["expected_digest"] = "a" * (40 if issubclass(model, ReviewedGuestIntent) else 64)
    body = {k: v for k, v in intent.items() if k in model.model_fields} | BODY.get(name, {})
    if name == "bulk_action":
        body |= {"action": "start", "targets": _targets()}
    elif name == "bulk_migrate":
        body |= {"target_node": "pve2", "targets": _targets()}
    elif name == "upload_custom_certificate":
        new = material()
        body |= {"certificates": new.pem, "key": new.key}
    return asked | {"json": body}


async def _unreachable(self):
    raise AdapterConnectionError("Connection to 192.0.2.1 failed", adapter_id="proxmox")


async def _login_refused(self):
    raise AdapterAuthenticationError("Proxmox refused the login", adapter_id="proxmox")


async def _every_call_refused(self):
    self._client = connected(lambda _r: httpx.Response(403, json={"data": None}))[1]
    self._connected = True
    return True


@pytest.fixture
def walk(power, monkeypatch, tmp_path):
    """Asks every route: the answers by route, and the routes that did ask the host."""

    async def ask(host, controller):
        reached, answers, asked = [], {}, set()

        async def connect(self):
            reached.append(1)
            return await host(self)

        monkeypatch.setattr(ProxmoxAdapter, "connect", connect)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://test",
        ) as client:
            for route in api.router.routes:
                if not isinstance(route, APIRoute):
                    continue
                name = route.endpoint.__name__
                reached.clear()
                reply = await client.request(**_request(route, controller))
                answers[name] = (reply.status_code, reply.text[:120])
                if reached:
                    asked.add(name)
        assert len(answers) > 100
        return answers, asked

    async def db():
        async with power.sessions() as session:
            yield session

    app = FastAPI()
    app.include_router(api.router, prefix="/hypervisor")
    setup_exception_handlers(app)
    app.dependency_overrides[api.get_db] = db
    app.dependency_overrides[get_current_active_user] = lambda: power.user
    monkeypatch.setattr(settings, "PROXMOX_UPLOAD_DIR", str(tmp_path))
    monkeypatch.setattr("app.adapters.proxmox.client._is_adapter_read_only", lambda: False)
    for service in (GatewayProxmoxVmService, GatewayProxmoxContainerService):
        monkeypatch.setattr(service, "_get_proxmox_adapter", staticmethod(build_proxmox_adapter))
    return ask


@pytest.mark.parametrize("host", [_unreachable, _login_refused, _every_call_refused])
async def test_no_route_answers_500_because_of_its_host(power, walk, host):
    """E432: the host's failure is a gateway error (502) or the route's own refusal."""
    answers, asked = await walk(host, power.controller)
    faults = [f"{name}: {answer}" for name, answer in answers.items() if answer[0] == 500]
    assert not faults, "\n".join(faults)
    # Every route was given what it takes and got as far as the host, but for the one that
    # only computes and the two that are always refused here in favour of staging.
    early = {name: answers[name] for name in answers if name not in asked}
    assert set(early) == {"evaluate_hysteresis", "restore_backup", "prune_backups"}, "\n".join(
        f"{name}: {answer}" for name, answer in early.items()
    )


async def test_every_route_says_when_the_controller_does_not_exist(walk):
    """E432: the same routes answered 500 for a controller that is not there."""
    answers, asked = await walk(_unreachable, uuid4())
    others = {name: answer for name, answer in answers.items() if answer[0] != 404}
    # These three name no controller.
    fleet = {"get_fleet_dashboard", "get_fleet_task_statistics", "evaluate_hysteresis"}
    assert set(others) == fleet, "\n".join(f"{name}: {answer}" for name, answer in others.items())
    # The fleet reads ask the organization's own controllers.
    assert asked == fleet - {"evaluate_hysteresis"}
