# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The SDN tab on a big cluster, and numbers Proxmox sends as text (E1439, E1440, E1442)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from app.adapters.proxmox import sdn
from app.adapters.proxmox import sdn_attachments as attachments
from app.adapters.proxmox import sdn_dependencies as deps
from app.adapters.proxmox.adapter import ProxmoxAdapter
from tests.adapters import test_proxmox_sdn_attachments as tab
from tests.adapters import test_proxmox_sdn_dependencies as graph


def _guest(vmid: int, **figures: Any) -> dict[str, Any]:
    return {"type": "qemu", "node": "pve1", "vmid": vmid, **figures}


def test_the_figures_of_many_guests_are_not_too_much() -> None:
    """Some 400 bytes of each guest are not kept: they alone refused the whole list."""
    figures = {"name": "guest-" + "n" * 300, "cpu": 0.0123456789, "maxmem": 8589934592}
    raw = [_guest(100 + n, **figures) for n in range(900)]
    assert len(json.dumps(raw)) > 262144
    rows, _omitted = attachments.inventory(raw, "vm")
    assert [r["vmid"] for r in rows] == list(range(100, 1000))


@pytest.mark.parametrize(
    ("path", "answer", "attribute"),
    [
        ("/cluster/resources", [_guest(100 + n) for n in range(1025)], "guest_inventory"),
        ("/cluster/sdn/vnets", [{"vnet": f"v{n}"} for n in range(513)], "vnets"),
    ],
    ids=["guests", "vnets"],
)
async def test_too_long_a_list_is_a_limit_and_not_a_bad_answer(
    path: str, answer: list[dict[str, Any]], attribute: str
) -> None:
    def dispatch(request: httpx.Request) -> httpx.Response:
        asked = request.url.path == path and request.url.params.get("type") != "node"
        return httpx.Response(200, json={"data": answer if asked else tab.fixture(request)})

    result = await tab.inspect(dispatch)
    read = getattr(result, attribute)
    read = read[0] if isinstance(read, list) else read
    assert (read.status, read.reason) == ("not_observed", "response_limit")
    assert result.response_limit_reached


async def test_too_long_a_catalogue_of_the_graph_is_a_limit() -> None:
    many = [{"zone": f"z{n}"} for n in range(deps.MAX_ITEMS + 1)]

    def dispatch(request: httpx.Request) -> httpx.Response:
        zones = request.url.path == "/cluster/sdn/zones"
        return httpx.Response(200, json={"data": many if zones else graph.fixture(request)})

    result = await graph.inspect(dispatch)
    zones = [c for c in result.collections if c.resource == "zones"]
    assert zones and {(c.status, c.reason) for c in zones} == {("not_observed", "response_limit")}
    assert result.response_limit_reached


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        ([{"zone": f"z{n}"} for n in range(513)], "too_large"),
        ([{"zone": "z", "nodes": "n" * 262145}], "too_large"),
        ([{"zone": "z"}, {"zone": "z"}], "invalid"),
        ({}, "invalid"),
    ],
    ids=["many", "long", "twice", "no list"],
)
async def test_the_inspection_tells_too_much_from_a_bad_answer(raw: Any, status: str) -> None:
    """E1515: more than 512 zones were shown as "Invalid provider response"."""

    class _Client:
        async def get(self, _path: str, **_kw: Any) -> Any:
            return raw

    read = await sdn.observe_collection(_Client(), "zones", "configured")
    assert (read.status, read.items) == (status, None)


@pytest.mark.parametrize("bad", [None, {}, [None], [{"zone": "../x"}]])
def test_a_bad_answer_stays_a_bad_answer(bad: Any) -> None:
    with pytest.raises(ValueError) as refused:
        deps.collection(bad, "zones")
    assert not isinstance(refused.value, sdn.TooLarge)


def test_a_number_sent_as_text_is_a_number() -> None:
    raw = [{"zone": "z", "mtu": "1450", "state": "changed", "pending": {"mtu": "9000"}}]
    rows, _omitted = sdn.collection(raw, "zones")
    assert (rows[0]["mtu"], rows[0]["pending"]["mtu"]) == (1450, 9000)


@pytest.mark.parametrize(
    "bad", ["", "-1", "1.5", "0x10", " 1", "4294967296", "12345678901", "\u0663"]
)
def test_text_that_is_no_number_is_still_refused(bad: str) -> None:
    with pytest.raises(ValueError):
        sdn.collection([{"zone": "z", "mtu": bad}], "zones")


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ({"cpus": "0.5"}, 1),
        ({"cpus": 0.5}, 1),
        ({"cpus": 4}, 4),
        ({"cpus": "2"}, 2),
        ({"maxcpu": 8}, 8),
        ({"cpus": None}, 0),
        ({}, 0),
    ],
)
def test_a_container_with_half_a_core_does_not_fail_its_list(
    raw: dict[str, Any], shown: int
) -> None:
    """E1440: a container without a core count is listed with its CPU limit."""
    guest = ProxmoxAdapter._parse_vm({"vmid": 101, "status": "running", **raw}, "pve1", "lxc")
    assert guest.cpus == shown
