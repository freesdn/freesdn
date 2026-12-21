# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A guest's cloud-init settings: read one value each, and an emptied setting removed.

Both found on the lab cluster (Proxmox VE 9.3.1, recorded in
``tests/adapters/test_proxmox_write_cassette.py::cloudinit_lifecycle``):

- Proxmox lists the settings as rows (``key``, ``value``, ``pending``, ``delete``); the
  service kept only a dict, so the guest drawer never showed one.
- Sent as ``nameserver=``, Proxmox answers 200 and keeps the old value, so a setting
  cleared in the drawer stayed while the page said saved. It goes in ``delete`` now.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from app.adapters.apply_context import apply_window
from app.adapters.proxmox.adapter import (
    ProxmoxAdapter,
    cloudinit_update_form,
    cloudinit_values,
)
from app.adapters.proxmox.client import ProxmoxClient, ProxmoxClientConfig

ROWS = [
    {"key": "ciuser", "value": "fsdn"},
    {"key": "nameserver", "value": "192.0.2.53", "pending": "192.0.2.54"},
    {"key": "searchdomain", "value": "old.invalid", "delete": 1},
    {"value": "no key"},
    "not a row",
]


def test_the_rows_become_one_value_each_the_one_the_next_drive_holds() -> None:
    assert cloudinit_values(ROWS) == {"ciuser": "fsdn", "nameserver": "192.0.2.54"}
    assert cloudinit_values({"ciuser": "x"}) == {"ciuser": "x"}
    assert cloudinit_values(None) == {}


@pytest.mark.parametrize(
    ("config", "form"),
    [
        ({"ciuser": "a", "nameserver": ""}, {"ciuser": "a", "delete": "nameserver"}),
        (
            {"nameserver": "", "searchdomain": "", "ipconfig0": "ip=dhcp"},
            {"ipconfig0": "ip=dhcp", "delete": "nameserver,searchdomain"},
        ),
        ({"ciuser": "a"}, {"ciuser": "a"}),
        ({"sshkeys": "", "delete": "cipassword"}, {"delete": "sshkeys,cipassword"}),
        ({"ciuser": "", "delete": "ciuser"}, {"delete": "ciuser"}),
    ],
    ids=["one-cleared", "two-cleared", "none-cleared", "merged-delete", "no-repeat"],
)
def test_an_emptied_setting_is_removed_and_one_left_out_is_kept(
    config: dict[str, Any], form: dict[str, Any]
) -> None:
    assert cloudinit_update_form(config) == form


class FakeProxmox:
    def __init__(self) -> None:
        self.forms: list[dict[str, list[str]]] = []
        self.calls: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path))
        if request.method == "POST" and request.url.path.endswith("/cloudinit"):
            # What Proxmox answers: the path takes GET and PUT only.
            return httpx.Response(501, json={"data": None})
        if request.method == "GET":
            return httpx.Response(200, json={"data": ROWS})
        self.forms.append(parse_qs(request.content.decode(), keep_blank_values=True))
        return httpx.Response(200, json={"data": None})


@pytest.fixture
def fake() -> FakeProxmox:
    return FakeProxmox()


@pytest.fixture
async def adapter(fake: FakeProxmox) -> Any:
    client = ProxmoxClient(ProxmoxClientConfig(host="192.0.2.1"))
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(fake), base_url="https://pve.invalid"
    )
    client._authenticated = True
    pve = ProxmoxAdapter(host="192.0.2.1", username="root", password="fixture")
    pve._client = client
    pve._connected = True
    try:
        yield pve
    finally:
        await client._http.aclose()


async def test_the_adapter_reads_one_value_each(adapter: Any) -> None:
    got = await adapter.get_guest_cloudinit("pve1", 9912)
    assert got.success, got.error
    assert got.data == {"ciuser": "fsdn", "nameserver": "192.0.2.54"}


async def test_the_adapter_sends_a_cleared_setting_as_a_removal(
    adapter: Any, fake: FakeProxmox
) -> None:
    with apply_window():
        got = await adapter.update_guest_cloudinit(
            "pve1", 9912, {"nameserver": "", "ciuser": "fsdn2"}, force=True
        )
    assert got.success, got.error
    assert fake.forms == [{"ciuser": ["fsdn2"], "delete": ["nameserver"]}]


async def test_regenerate_puts_to_the_cloudinit_path(adapter: Any, fake: FakeProxmox) -> None:
    """Proxmox regenerates the drive on PUT ``.../cloudinit``; the POST the adapter sent
    was refused, so the drawer's Regenerate always answered 500 (lab, VE 9.3.1)."""
    with apply_window():
        got = await adapter.regenerate_cloudinit("pve1", 9912, force=True)
    assert got.success, got.error
    method, path = fake.calls[-1]
    assert method == "PUT"
    assert path.endswith("/nodes/pve1/qemu/9912/cloudinit")
