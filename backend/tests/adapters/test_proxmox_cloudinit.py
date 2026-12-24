# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A guest's cloud-init settings: read one value each, and an emptied setting removed.

Both found on the lab cluster (Proxmox VE 9.3.1, recorded in
``tests/adapters/test_proxmox_write_cassette.py::cloudinit_lifecycle``):

- Proxmox lists the settings as rows (``key``, ``value``, ``pending``, ``delete``); the
  service kept only a dict, so the guest drawer never showed one.
- Sent as ``nameserver=``, Proxmox answers 200 and keeps the old value, so a setting
  cleared in the drawer stayed while the page said saved. It goes in ``delete`` now.

E1067: Proxmox keeps ``ipconfig0`` as one text, so a new address saved in the drawer took
the gateway and the IPv6 part off the guest. The guest's value is read first now, and the
parts the save does not name are kept.

E1090: a stray comma took them off again, and a change made in Proxmox between the read and
the write was undone. The digest of the read goes with the write.
"""

from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from urllib.parse import parse_qs
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.adapters.proxmox.adapter import (
    CHANGED_SINCE_READ,
    ProxmoxAdapter,
    cloudinit_update_form,
    cloudinit_values,
)
from app.adapters.proxmox.client import ProxmoxClient, ProxmoxClientConfig
from app.modules.hypervisor import api
from app.modules.hypervisor.schemas import CloudInitConfig
from app.modules.hypervisor.service import HypervisorService
from app.services import device_writes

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


READ, LATER = "0" * 40, "1" * 40


class FakeProxmox:
    def __init__(self) -> None:
        self.forms: list[dict[str, list[str]]] = []
        self.calls: list[tuple[str, str]] = []
        self.config: dict[str, Any] = {}
        self.config_status = 200
        self.digest = READ
        self.changed_after_the_read = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path))
        if request.method == "POST" and request.url.path.endswith("/cloudinit"):
            # What Proxmox answers: the path takes GET and PUT only.
            return httpx.Response(501, json={"data": None})
        if request.method == "GET" and request.url.path.endswith("/config"):
            shown = {"digest": self.digest, **self.config}
            if self.changed_after_the_read:
                self.digest = LATER
            return httpx.Response(self.config_status, json={"data": shown})
        if request.method == "GET":
            return httpx.Response(200, json={"data": ROWS})
        form = parse_qs(request.content.decode(), keep_blank_values=True)
        if form.get("digest", [self.digest]) != [self.digest]:
            # What a VM's configuration answers (qemu-server's public source).
            text = "checksum mismatch (file change by other user?)\n"
            return httpx.Response(500, json={"data": None, "message": text})
        self.forms.append(form)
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


# -- E1067 --------------------------------------------------------------------------------

BOTH = "ip=192.0.2.10/24,gw=192.0.2.1,ip6=2001:db8::10/64,gw6=2001:db8::1"
CONFIG_PATH = "/nodes/pve1/qemu/9912/config"


@pytest.fixture
def save(adapter: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Saves as the guest drawer does, through the route, to this Proxmox."""

    async def _written(*_a: Any, perform: Any, **_kw: Any) -> Any:
        with apply_window():
            return await perform()

    controller = SimpleNamespace(id=uuid4())
    monkeypatch.setattr(api, "_get_controller", AsyncMock(return_value=controller))
    monkeypatch.setattr(device_writes, "write_controller_config", _written)
    connected = AsyncMock(return_value=nullcontext(adapter))
    monkeypatch.setattr(HypervisorService, "_get_adapter", staticmethod(connected))

    async def _save(**settings: str) -> Any:
        body = CloudInitConfig(**settings)
        return await api.update_cloudinit(controller.id, "pve1", 9912, body, None, None)

    return _save


@pytest.mark.parametrize(
    ("held", "given", "sent"),
    [
        (BOTH, "ip=192.0.2.11/24", BOTH.replace(".10/", ".11/")),
        (BOTH, "ip6=2001:db8::11/64", BOTH.replace("::10/", "::11/")),
        (BOTH, "gw=192.0.2.2", BOTH.replace("gw=192.0.2.1", "gw=192.0.2.2")),
        (BOTH, "gw=", "ip=192.0.2.10/24,ip6=2001:db8::10/64,gw6=2001:db8::1"),
        (BOTH, "ip6=", "ip=192.0.2.10/24,gw=192.0.2.1"),
        # Proxmox refuses a gateway beside these.
        (BOTH, "ip=dhcp", "ip=dhcp,ip6=2001:db8::10/64,gw6=2001:db8::1"),
        (BOTH, "ip6=auto", "ip=192.0.2.10/24,gw=192.0.2.1,ip6=auto"),
        (BOTH, "ip6=dhcp", "ip=192.0.2.10/24,gw=192.0.2.1,ip6=dhcp"),
        # Another network, with its gateway or without one.
        (
            "ip=192.0.2.10/24,gw=192.0.2.1",
            "ip=198.51.100.5/24,gw=198.51.100.1",
            "ip=198.51.100.5/24,gw=198.51.100.1",
        ),
        ("ip=192.0.2.10/24,gw=192.0.2.1", "ip=198.51.100.5/24,gw=", "ip=198.51.100.5/24"),
        # The gateway was outside the guest's network before: a routed address.
        (
            "ip=192.0.2.10/32,gw=203.0.113.1",
            "ip=192.0.2.11/32",
            "ip=192.0.2.11/32,gw=203.0.113.1",
        ),
        (
            "ip6=2001:db8::10/64,gw6=fe80::1",
            "ip6=2001:db8:1::10/64",
            "ip6=2001:db8:1::10/64,gw6=fe80::1",
        ),
        (None, "ip=192.0.2.11/24,gw=192.0.2.1", "ip=192.0.2.11/24,gw=192.0.2.1"),
        # Not in Proxmox's form: Proxmox says what is wrong with it.
        (BOTH, "192.0.2.11/24", "192.0.2.11/24"),
        # E1090: a stray comma, in the save or in the guest's own value.
        (BOTH, "ip=192.0.2.11/24,", BOTH.replace(".10/", ".11/")),
        (BOTH, ", ip=192.0.2.11/24,,", BOTH.replace(".10/", ".11/")),
        (f"{BOTH},", "ip=192.0.2.11/24", BOTH.replace(".10/", ".11/")),
    ],
    ids=[
        "address",
        "ipv6-address",
        "gateway",
        "gateway-removed",
        "ipv6-removed",
        "dhcp",
        "ipv6-auto",
        "ipv6-dhcp",
        "moved-with-gateway",
        "moved-without-gateway",
        "routed",
        "ipv6-link-local-gateway",
        "first-address",
        "other-form",
        "comma-at-the-end",
        "commas",
        "comma-in-the-guest",
    ],
)
async def test_an_address_keeps_the_parts_a_save_does_not_name(
    save: Any, fake: FakeProxmox, held: str | None, given: str, sent: str
) -> None:
    """E1067: the text went out as it was typed, and the rest was gone."""
    fake.config = {} if held is None else {"ipconfig0": held}

    await save(ipconfig0=given)

    (form,) = fake.forms
    assert form["ipconfig0"] == [sent]
    assert set(form) <= {"ipconfig0", "digest"}
    # Read first, then written.
    assert fake.calls == [("GET", CONFIG_PATH), ("PUT", CONFIG_PATH)]


@pytest.mark.parametrize(
    ("given", "text"),
    [
        (
            "ip=198.51.100.5/24",
            "The guest's gateway is not in the network of the new address. Write the new "
            "address with its gateway (ip=...,gw=...), or with gw= to remove it. "
            "Nothing was changed (ipconfig0 was refused).",
        ),
        (
            "ip6=2001:db8:1::5/64",
            "The guest's IPv6 gateway is not in the network of the new address. Write the "
            "new address with its gateway (ip6=...,gw6=...), or with gw6= to remove it. "
            "Nothing was changed (ipconfig0 was refused).",
        ),
    ],
    ids=["ipv4", "ipv6"],
)
async def test_a_gateway_the_new_address_cannot_reach_is_refused(
    save: Any, fake: FakeProxmox, given: str, text: str
) -> None:
    """E1067: neither written nor dropped unseen. Its address is not in the text: every
    reply masks ``ipconfig0``."""
    fake.config = {"ipconfig0": BOTH}

    with pytest.raises(HTTPException) as refused:
        await save(ipconfig0=given, ciuser="ops")

    assert (refused.value.status_code, refused.value.detail) == (400, text)
    assert fake.forms == []


@pytest.mark.parametrize("given", [",", " ", " , ,", "=", " = ,"])
async def test_a_value_without_any_part_is_refused_before_anything_is_sent(
    save: Any, fake: FakeProxmox, given: str
) -> None:
    """A value of only commas or blanks went to Proxmox as it was typed."""
    fake.config = {"ipconfig0": BOTH}

    with pytest.raises(HTTPException) as refused:
        await save(ipconfig0=given, ciuser="ops")

    assert (refused.value.status_code, refused.value.detail) == (
        400,
        "The IP configuration names no part, such as ip=... or gw=.... Leave it out to keep "
        "what the guest has, or name a part empty (gw=) to remove it. "
        "Nothing was changed (ipconfig0 was refused).",
    )
    assert fake.calls == []


async def test_an_address_with_every_part_named_empty_is_removed(
    save: Any, fake: FakeProxmox
) -> None:
    """The page's way to clear one: its empty field means "keep". The API's other way, an
    empty value, is in ``test_a_save_without_an_address_reads_nothing``."""
    fake.config = {"ipconfig0": BOTH}

    await save(ipconfig0="ip=,gw=,ip6=,gw6=")

    assert fake.forms == [{"delete": ["ipconfig0"], "digest": [READ]}]


async def test_an_address_that_did_not_change_is_not_written(save: Any, fake: FakeProxmox) -> None:
    """E1067: alone it needs no write; beside another setting only that one is sent."""
    fake.config = {"ipconfig0": BOTH, "ipconfig1": "ip=dhcp"}

    await save(ipconfig0="ip=192.0.2.10/24", ipconfig1="ip=dhcp")
    assert fake.forms == []

    await save(ipconfig0="gw=192.0.2.1,ip=192.0.2.10/24", ciuser="ops")
    assert fake.forms == [{"ciuser": ["ops"], "digest": [READ]}]


async def test_nothing_is_written_when_the_guest_cannot_be_read(
    save: Any, fake: FakeProxmox
) -> None:
    """E1067: without the value that is there, nobody knows what a save would take away."""
    fake.config_status = 403
    with pytest.raises(HTTPException) as refused:
        await save(ipconfig0="ip=192.0.2.11/24")
    assert refused.value.status_code == 400
    assert fake.forms == []


async def test_a_change_made_in_proxmox_in_between_is_not_overwritten(
    save: Any, fake: FakeProxmox
) -> None:
    """E1090: a gateway changed there after the read went back to the older one."""
    fake.config = {"ipconfig0": BOTH}
    fake.changed_after_the_read = True

    with pytest.raises(HTTPException) as refused:
        await save(ipconfig0="ip=192.0.2.11/24")

    assert (refused.value.status_code, refused.value.detail) == (400, CHANGED_SINCE_READ)
    assert fake.forms == []


async def test_a_save_without_an_address_reads_nothing(save: Any, fake: FakeProxmox) -> None:
    await save(ciuser="ops", ipconfig0="")
    assert fake.calls == [("PUT", CONFIG_PATH)]
    assert fake.forms == [{"ciuser": ["ops"], "delete": ["ipconfig0"]}]
