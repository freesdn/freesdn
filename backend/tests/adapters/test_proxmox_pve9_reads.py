# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Proxmox reads found wrong on the lab cluster (Proxmox VE 9.3.1, 2026-12-07).

- Proxmox answers a refused call with HTTP 500 and its own JSON envelope ("binary not
  installed: /usr/bin/ceph-mon" on a node without Ceph). The client counted each as a
  controller failure, so five Ceph reads opened the breaker and every read of the cluster
  then failed for 60 s.
- ``/cluster/nextid`` answers ``"100"`` (a string); the read refused it.
- PVE 9 answers ``/cluster/ha/groups`` with "ha groups have been migrated to rules".
- The Ceph reads said only "ProxmoxApiError".

Offline: an httpx MockTransport answers like the lab cluster did.
"""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from app.adapters.proxmox import client as client_module
from app.adapters.proxmox.adapter import HA_GROUPS_REPLACED, HA_RULES_ABSENT, ProxmoxAdapter

CEPH_REFUSAL = {"data": None, "message": "binary not installed: /usr/bin/ceph-mon\n"}
CEPH_READS = [
    "get_ceph_status",
    "get_ceph_osd",
    "get_ceph_pools",
    "get_ceph_mon",
    "get_ceph_mds",
    "get_ceph_fs",
    "get_ceph_crush_rules",
]


@pytest.fixture
def cluster(monkeypatch):
    """A fake Proxmox API: ``state.routes`` maps a path to a response maker."""
    state = SimpleNamespace(routes={}, requests=[], seen=[])

    def respond(request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api2/json")
        state.requests.append(path)
        state.seen.append(request)
        make = state.routes.get(path)
        if make is None:
            return httpx.Response(404, json={"data": None, "message": "no such path"})
        return make()

    def build(**kwargs):
        kwargs.pop("transport", None)
        return httpx.AsyncClient(**kwargs, transport=httpx.MockTransport(respond))

    monkeypatch.setattr(client_module, "build_async_client", build)
    monkeypatch.setattr(client_module, "_reachability", client_module._ReachabilityTracker())
    monkeypatch.setattr(client_module, "_ticket_cache", client_module._TicketCache())
    monkeypatch.setattr(client_module, "_connection_cache", client_module._ConnectionCache())
    return state


async def _adapter() -> ProxmoxAdapter:
    adapter = ProxmoxAdapter(
        "pve.example.test", token_id="freesdn@pve!freesdn", token_secret="s3cret-token"
    )
    await adapter.connect()
    return adapter


async def test_ceph_refusals_do_not_open_the_breaker(cluster):
    for read in ("status", "osd", "pool", "mon", "mds", "fs", "rules"):
        cluster.routes[f"/nodes/pve1/ceph/{read}"] = lambda: httpx.Response(500, json=CEPH_REFUSAL)
    cluster.routes["/nodes/pve1/subscription"] = lambda: httpx.Response(
        200, json={"data": {"status": "notfound"}}
    )
    # VE 7 moved the pool list; VE 9 no longer has the old path.
    cluster.routes["/nodes/pve1/ceph/pools"] = lambda: httpx.Response(
        501, json={"data": None, "message": "Method 'GET /nodes/pve1/ceph/pools' not implemented"}
    )
    adapter = await _adapter()

    for name in CEPH_READS:
        result = await getattr(adapter, name)("pve1")
        assert result.success is False
        assert result.error == "Ceph is not installed on node pve1"

    # The old client had opened the breaker by now and failed this without a request.
    result = await adapter.get_node_subscription("pve1")
    assert result.success is True
    assert cluster.requests[-1] == "/nodes/pve1/subscription"
    assert adapter._client._circuit.state == "closed"


async def test_ceph_that_was_never_set_up_is_said(cluster):
    """E509: with the packages alone Proxmox has other words, which read as a failure."""
    message = "pveceph configuration not initialized - missing '/etc/pve/ceph.conf'\n"
    cluster.routes["/nodes/pve1/ceph/status"] = lambda: httpx.Response(
        500, json={"data": None, "message": message}
    )
    adapter = await _adapter()
    result = await adapter.get_ceph_status("pve1")
    assert result.error == "Ceph is installed but not set up on node pve1"


async def test_a_500_without_proxmox_envelope_still_opens_the_breaker(cluster):
    """A proxy's or a broken server's 500 (no JSON envelope) is still a health failure."""
    cluster.routes["/nodes"] = lambda: httpx.Response(
        500, text="<html>Internal Server Error</html>"
    )
    adapter = await _adapter()
    for _ in range(5):
        assert (await adapter.get_nodes()).success is False
    sent = len(cluster.requests)
    assert (await adapter.get_nodes()).success is False
    assert len(cluster.requests) == sent  # failed fast: the breaker is open
    assert adapter._client._circuit.state == "open"


@pytest.mark.parametrize("answer, expected", [("100", 100), (104, 104)])
async def test_next_vmid_takes_proxmox_string_and_int(cluster, answer, expected):
    cluster.routes["/cluster/nextid"] = lambda: httpx.Response(200, json={"data": answer})
    adapter = await _adapter()
    result = await adapter.get_next_vmid()
    assert result.success is True
    assert result.data == expected


@pytest.mark.parametrize("answer", ["abc", "99", "１２３", None, 12.0])
async def test_next_vmid_still_refuses_what_is_not_a_vmid(cluster, answer):
    cluster.routes["/cluster/nextid"] = lambda: httpx.Response(200, json={"data": answer})
    adapter = await _adapter()
    assert (await adapter.get_next_vmid()).success is False


async def test_ha_groups_on_pve9_say_they_became_rules(cluster):
    cluster.routes["/cluster/ha/groups"] = lambda: httpx.Response(
        500,
        json={
            "data": None,
            "message": "cannot index groups: ha groups have been migrated to rules\n",
        },
    )
    adapter = await _adapter()
    result = await adapter.get_ha_groups()
    assert result.success is False
    assert result.error == HA_GROUPS_REPLACED


async def test_ha_groups_on_pve8_still_read(cluster):
    cluster.routes["/cluster/ha/groups"] = lambda: httpx.Response(
        200, json={"data": [{"group": "g1", "nodes": "pve1,pve2", "nofailback": 0}]}
    )
    adapter = await _adapter()
    result = await adapter.get_ha_groups()
    assert result.success is True
    assert [g.group for g in result.data] == ["g1"]


# The hypervisor service named five failed reads "Firewall rules unavailable".


def _service_with(adapter_result_by_read: dict):
    from unittest.mock import AsyncMock, MagicMock

    from app.modules.hypervisor import service as services

    adapter = AsyncMock(spec=ProxmoxAdapter)
    adapter.__aenter__.return_value = adapter
    for read, result in adapter_result_by_read.items():
        getattr(adapter, read).return_value = result
    svc = services.HypervisorService(MagicMock())
    svc._get_adapter = AsyncMock(return_value=adapter)
    return svc


@pytest.mark.parametrize(
    "call, read, expected",
    [
        ("get_node_services", "get_node_services", "Node services unavailable"),
        ("get_node_disks", "get_node_disks", "Node disks unavailable"),
        ("get_node_syslog", "get_node_syslog", "Node syslog unavailable"),
        ("get_ha_resources", "get_ha_resources", "HA resources unavailable"),
        ("get_ha_groups", "get_ha_groups", "HA groups unavailable"),
        ("get_ha_rules", "get_ha_rules", "HA rules unavailable"),
    ],
)
async def test_service_reads_name_themselves(call, read, expected):
    from app.adapters.base import AdapterResult

    svc = _service_with({read: AdapterResult.fail("private diagnostic")})
    args = {
        "get_node_services": ("pve1",),
        "get_node_disks": ("pve1",),
        "get_node_syslog": ("pve1", 50, 0),
    }.get(call, ())
    with pytest.raises(ConnectionError) as caught:
        await getattr(svc, call)(SimpleNamespace(), *args)
    assert str(caught.value) == expected
    assert "private diagnostic" not in str(caught.value)


async def test_service_ha_groups_on_pve9_says_why():
    from app.adapters.base import AdapterResult

    svc = _service_with({"get_ha_groups": AdapterResult.fail(HA_GROUPS_REPLACED)})
    with pytest.raises(ConnectionError, match="replaced HA groups with HA rules"):
        await svc.get_ha_groups(SimpleNamespace())


# A token given as the login (the cassette helper and the controller-row path pass it so).


async def test_token_id_as_login_is_token_auth(cluster):
    cluster.routes["/cluster/nextid"] = lambda: httpx.Response(200, json={"data": "100"})
    adapter = ProxmoxAdapter("pve.example.test", "freesdn@pve!freesdn", "s3cret-token")
    assert await adapter.connect() is True
    assert (await adapter.get_next_vmid()).data == 100
    assert "/access/ticket" not in cluster.requests
    assert cluster.seen[-1].headers["Authorization"] == (
        "PVEAPIToken=freesdn@pve!freesdn=s3cret-token"
    )


@pytest.mark.parametrize("username", ["root@pam", "ops!team@pam", "freesdn@pve!"])
async def test_a_user_login_still_takes_a_ticket(cluster, username):
    cluster.routes["/access/ticket"] = lambda: httpx.Response(
        200, json={"data": {"ticket": "PVE:t", "CSRFPreventionToken": "c", "username": username}}
    )
    adapter = ProxmoxAdapter("pve.example.test", username, "pw")
    await adapter.connect()
    assert cluster.requests[:1] == ["/access/ticket"]
    assert "Authorization" not in cluster.seen[0].headers


# Ceph OSDs: Proxmox answers ceph/osd with the CRUSH tree (lab VE 9.3, Ceph 20.2, trimmed).


def _osd(n: int, host: str, status: str = "up") -> dict:
    return {
        "id": str(n),
        "name": f"osd.{n}",
        "type": "osd",
        "leaf": 1,
        "host": host,
        "status": status,
        "in": 1,
        "total_space": 51535413248,
        "bytes_used": 722526208,
        "percent_used": 1.40202328935053,
        "device_class": "hdd",
        "crush_weight": 0.0468902587890625,
    }


LAB_OSD_TREE = {
    "flags": "sortbitwise,recovery_deletes,purged_snapdirs,pglog_hardlimit",
    "root": {
        "leaf": 0,
        "children": [
            {
                "id": -1,
                "name": "default",
                "type": "root",
                "leaf": 0,
                "children": [
                    {
                        "id": -7,
                        "name": "pve3",
                        "type": "host",
                        "leaf": 0,
                        "children": [_osd(2, "pve3")],
                    },
                    {
                        "id": -5,
                        "name": "pve2",
                        "type": "host",
                        "leaf": 0,
                        "children": [_osd(1, "pve2", status="down")],
                    },
                    {
                        "id": -3,
                        "name": "pve1",
                        "type": "host",
                        "leaf": 0,
                        "children": [_osd(0, "pve1")],
                    },
                ],
            }
        ],
    },
}


async def test_ceph_osds_come_out_of_proxmox_crush_tree(cluster):
    cluster.routes["/nodes/pve3/ceph/osd"] = lambda: httpx.Response(
        200, json={"data": LAB_OSD_TREE}
    )
    adapter = await _adapter()
    result = await adapter.get_ceph_osd("pve3")
    assert result.success is True
    rows = {r["name"]: r for r in result.data}
    assert sorted(rows) == ["osd.0", "osd.1", "osd.2"]
    assert rows["osd.2"]["host"] == "pve3" and rows["osd.2"]["up"] is True
    assert rows["osd.1"]["up"] is False
    assert rows["osd.0"]["total_bytes"] == 51535413248
    assert rows["osd.0"]["used_bytes"] == 722526208
    assert rows["osd.0"]["avail_bytes"] == 51535413248 - 722526208
    assert rows["osd.0"]["device_class"] == "hdd"
    assert all("children" not in r for r in result.data)


async def test_ceph_osd_host_comes_from_the_tree_when_missing(cluster):
    tree = {
        "root": {
            "children": [
                {
                    "type": "host",
                    "name": "pve1",
                    "children": [{"type": "osd", "name": "osd.0", "id": "0", "status": "down"}],
                }
            ]
        }
    }
    cluster.routes["/nodes/pve1/ceph/osd"] = lambda: httpx.Response(200, json={"data": tree})
    adapter = await _adapter()
    (row,) = (await adapter.get_ceph_osd("pve1")).data
    assert row["host"] == "pve1" and row["up"] is False and "total_bytes" not in row


async def test_ceph_osd_list_answer_still_reads(cluster):
    rows = [{"id": 0, "name": "osd.0", "up": 1}]
    cluster.routes["/nodes/pve1/ceph/osd"] = lambda: httpx.Response(200, json={"data": rows})
    adapter = await _adapter()
    assert (await adapter.get_ceph_osd("pve1")).data == rows


# A refused permission: Proxmox names it in the status line (office PVE 9.3.1, a PVEAuditor
# token, 2026-12-07); the read said only "ProxmoxApiError".


def _denied(detail: str):
    reason = f"Permission check failed ({detail})".encode()
    return lambda: httpx.Response(
        403, json={"data": None}, extensions={"reason_phrase": reason}
    )


def _a_log(cluster, lines: int):
    """The node's log as PVE 9 gives it: counted from the oldest line, with the number of all."""

    def answer() -> httpx.Response:
        asked = cluster.seen[-1].url.params
        start, limit = int(asked["start"]), int(asked["limit"])
        of = [f"{asked.get('service', 'any')} {n}" for n in range(1, lines + 1)]
        rows = [{"n": start + k + 1, "t": t} for k, t in enumerate(of[start : start + limit])]
        return httpx.Response(200, json={"data": rows, "total": lines})

    cluster.routes["/nodes/pve1/syslog"] = answer


@pytest.mark.parametrize(
    ("lines", "asked", "given"),
    [
        (42583, {"limit": 50}, range(42534, 42584)),
        (42583, {"limit": 50, "start": 50}, range(42484, 42534)),
        (42583, {"limit": 9000}, range(42084, 42584)),
        (30, {"limit": 50}, range(1, 31)),
        (30, {"limit": 20, "start": 20}, range(1, 11)),
        (30, {"limit": 20, "start": 30}, range(0)),
        (0, {"limit": 50}, range(0)),
    ],
    ids=["newest", "the-page-before", "at-most-500", "short", "its-first-page", "past", "empty"],
)
async def test_the_node_log_gives_the_newest_lines(cluster, lines, asked, given):
    """E946, lab 9.x: Proxmox counts from the oldest line, and the log of a node ended weeks
    ago."""
    _a_log(cluster, lines)
    adapter = await _adapter()

    result = await adapter.get_node_syslog("pve1", **asked)

    assert result.success is True
    assert [row["n"] for row in result.data] == list(given)


async def test_the_node_log_of_one_service_is_counted_for_itself(cluster):
    _a_log(cluster, 7)
    adapter = await _adapter()

    result = await adapter.get_node_syslog("pve1", limit=2, service="pveproxy")

    assert [row["t"] for row in result.data] == ["pveproxy 6", "pveproxy 7"]


async def test_a_node_log_without_its_length_is_no_old_log(cluster):
    cluster.routes["/nodes/pve1/syslog"] = lambda: httpx.Response(
        200, json={"data": [{"n": 1, "t": "weeks ago"}]}
    )
    adapter = await _adapter()

    result = await adapter.get_node_syslog("pve1")

    assert result.success is False and "how many lines" in result.error


async def test_a_missing_privilege_is_named(cluster):
    cluster.routes["/nodes/pve1/syslog"] = _denied("/nodes/pve1, Sys.Syslog")
    adapter = await _adapter()
    result = await adapter.get_node_syslog("pve1")
    assert result.success is False
    assert result.error == (
        "Proxmox refused this: the user or API token FreeSDN uses lacks Sys.Syslog on "
        "/nodes/pve1. Grant it in Proxmox under Datacenter, Permissions."
    )
    assert adapter._client._circuit.state == "closed"


async def test_any_of_several_privileges_is_named(cluster):
    cluster.routes["/nodes/pve1/apt/update"] = _denied("/nodes/pve1, Sys.Audit|Sys.Modify")
    adapter = await _adapter()
    result = await adapter.get_node_apt_updates("pve1")
    assert "lacks Sys.Audit or Sys.Modify on /nodes/pve1." in result.error


async def test_a_ceph_read_names_the_missing_privilege(cluster):
    cluster.routes["/nodes/pve1/ceph/status"] = _denied("/, Sys.Audit")
    adapter = await _adapter()
    result = await adapter.get_ceph_status("pve1")
    assert "lacks Sys.Audit on /." in result.error


@pytest.mark.parametrize(
    "reason",
    [b"Permission check failed (user != root@pam)", b"Forbidden", b""],
)
async def test_a_refusal_without_a_privilege_stays_terse(cluster, reason):
    cluster.routes["/nodes/pve1/syslog"] = lambda: httpx.Response(
        403, json={"data": None}, extensions={"reason_phrase": reason}
    )
    adapter = await _adapter()
    result = await adapter.get_node_syslog("pve1")
    assert result.error == "ProxmoxApiError"


async def test_service_says_which_privilege_is_missing():
    from app.adapters.base import AdapterResult
    from app.adapters.proxmox.adapter import _api_failure
    from app.adapters.proxmox.client import ProxmoxApiError

    refused = _api_failure(
        ProxmoxApiError("x", 403, missing_privilege="Sys.Syslog", acl_path="/nodes/pve1")
    )
    svc = _service_with({"get_node_syslog": refused})
    with pytest.raises(ConnectionError, match="lacks Sys.Syslog on /nodes/pve1"):
        await svc.get_node_syslog(SimpleNamespace(), "pve1", 50, 0)

    svc = _service_with({"get_node_disks": AdapterResult.fail("ProxmoxApiError")})
    with pytest.raises(ConnectionError, match="^Node disks unavailable$"):
        await svc.get_node_disks(SimpleNamespace(), "pve1")


@pytest.mark.parametrize("answer", ["100", 100])
async def test_vmid_unused_takes_proxmox_string_and_int(cluster, answer):
    # The reviewed creation and deletion read this; the int-only check refused every
    # creation on the lab cluster (2026-12-07).
    cluster.routes["/cluster/nextid"] = lambda: httpx.Response(200, json={"data": answer})
    adapter = await _adapter()
    result = await adapter.assert_vmid_unused(100)
    assert result.success is True
    assert result.data == 100


@pytest.mark.parametrize("answer", ["101", 101, "abc", "１００", None, 100.0, True])
async def test_vmid_unused_refuses_another_id_or_a_non_id(cluster, answer):
    cluster.routes["/cluster/nextid"] = lambda: httpx.Response(200, json={"data": answer})
    adapter = await _adapter()
    assert (await adapter.assert_vmid_unused(100)).success is False


# HA rules, which replaced HA groups in Proxmox VE 9 (the lab cluster's answer, 2026-12-08).

LAB_HA_RULES = [
    {
        "rule": "fsdn-prefer-pve1",
        "type": "node-affinity",
        "affinity": "positive",
        "resources": "ct:200,vm:201",
        "comment": "FreeSDN lab: prefer pve1, fail over anywhere",
        "order": 1,
        "digest": "6917c081df92b4e64b0442ef870934182edfc974",
        "strict": 0,
        "nodes": "pve1:2,pve2:1,pve3:1",
    },
    {"rule": "apart", "type": "resource-affinity", "affinity": "negative",
     "resources": "vm:101,vm:102", "disable": 1, "order": 2},
    {"rule": "pinned", "type": "node-affinity", "resources": "vm:103", "nodes": "pve3",
     "strict": 1, "order": 3},
]


async def test_ha_rules_read_as_the_lab_cluster_lists_them(cluster):
    cluster.routes["/cluster/ha/rules"] = lambda: httpx.Response(200, json={"data": LAB_HA_RULES})
    adapter = await _adapter()
    result = await adapter.get_ha_rules()
    assert result.success is True
    prefer, apart, pinned = result.data
    assert (prefer.rule, prefer.type, prefer.resources) == (
        "fsdn-prefer-pve1", "node-affinity", ["ct:200", "vm:201"])
    assert [(n.node, n.priority) for n in prefer.nodes] == [("pve1", 2), ("pve2", 1), ("pve3", 1)]
    assert (prefer.strict, prefer.disabled) == (False, False)
    assert (apart.affinity, apart.disabled, apart.nodes) == ("negative", True, [])
    assert [(n.node, n.priority) for n in pinned.nodes] == [("pve3", None)]
    assert pinned.strict is True


async def test_ha_rules_on_an_older_proxmox_say_it_has_groups(cluster):
    cluster.routes["/cluster/ha/rules"] = lambda: httpx.Response(
        501, json={"data": None, "message": "Method 'GET /cluster/ha/rules' not implemented"}
    )
    adapter = await _adapter()
    result = await adapter.get_ha_rules()
    assert result.success is False
    assert result.error == HA_RULES_ABSENT


async def test_service_ha_rules_answer_the_api_shape():
    from app.adapters.base import AdapterResult
    from app.adapters.proxmox.adapter import _ha_rule

    svc = _service_with({"get_ha_rules": AdapterResult.ok([_ha_rule(LAB_HA_RULES[0])])})
    (rule,) = await svc.get_ha_rules(SimpleNamespace())
    assert rule.model_dump() == {
        "rule": "fsdn-prefer-pve1",
        "type": "node-affinity",
        "resources": ["ct:200", "vm:201"],
        "nodes": [{"node": "pve1", "priority": 2}, {"node": "pve2", "priority": 1},
                  {"node": "pve3", "priority": 1}],
        "affinity": "positive",
        "strict": False,
        "disabled": False,
        "comment": "FreeSDN lab: prefer pve1, fail over anywhere",
    }


async def test_service_ha_rules_on_an_older_proxmox_says_why():
    from app.adapters.base import AdapterResult

    svc = _service_with({"get_ha_rules": AdapterResult.fail(HA_RULES_ABSENT)})
    with pytest.raises(ConnectionError, match="has HA groups, not HA rules"):
        await svc.get_ha_rules(SimpleNamespace())


@pytest.mark.parametrize(
    ("said", "shown"),
    [
        ({"type": "nvme", "rpm": 0}, "nvme"),
        ({"type": "ssd", "rpm": 0}, "ssd"),
        ({"type": "hdd", "rpm": 7200}, "hdd"),
        ({"type": "usb", "rpm": -1}, "usb"),
        ({"type": "unknown", "rpm": -1}, ""),
        ({"rpm": "0"}, "ssd"),
        ({"rpm": -1}, ""),
        ({}, ""),
    ],
)
async def test_a_disk_is_what_proxmox_says_it_is(cluster, said, shown):
    """E944: taken from the speed, NVMe read as ssd, USB and unknown disks as hdd."""
    disk = {"devpath": "/dev/x", "size": 1, **said}
    cluster.routes["/nodes/pve1/disks/list"] = lambda: httpx.Response(200, json={"data": [disk]})
    result = await (await _adapter()).get_node_disks("pve1")
    assert [d.disk_type for d in result.data] == [shown]
