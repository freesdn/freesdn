# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Network and port-profile writes as an Omada 6.3 controller takes them.

The fake controller below answers writes the way the lab controller (Omada
Network Application 6.3.0.111) answered FreeSDN's bodies on 2026-12-15:

* a network is created only with ``purpose``, ``igmpSnoopEnable`` and the tag as
  ``vlan``; ``vlanId`` and ``description`` are ignored;
* a network PATCH replaces the whole network: a field it leaves out goes back to
  its default, a body of only the changed field is refused (-1001), and so is the
  empty ``dhcpGuard`` object the controller itself reads back;
* port profiles live at ``/setting/lan/profiles``; ``profileOverrides`` answers
  -1600 to every method; a profile PATCH must carry the whole profile.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from app.adapters.omada import client as client_mod
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.client import OmadaApiClient, OmadaClientConfig
from tests.adapters.omada.test_real_controller_semantics import (
    API,
    CID,
    SITE,
    FakeOmadaController,
    _err,
    _ok,
    _page,
)

NETS = f"/sites/{SITE}/setting/lan/networks"
PROFILES = f"/sites/{SITE}/setting/lan/profiles"
# What 6.3 fills in for a VLAN-only network it was not told about.
NETWORK_DEFAULTS: dict[str, Any] = {
    "vlanType": 0,
    "isolation": False,
    "fastLeaveEnable": False,
    "mldSnoopEnable": False,
    "dhcpGuard": {},
    "dhcpv6Guard": {},
    "deviceType": 0,
    "application": 0,
}
NETWORK_KEYS = {*NETWORK_DEFAULTS, "name", "purpose", "vlan", "igmpSnoopEnable"}
PROFILE = {
    "name": "cams",
    "poe": 2,
    "lldpMedEnable": True,
    "spanningTreeEnable": True,
    "spanningTreeSetting": {"priority": 128, "edgePort": False},
    "dhcpL2RelaySettings": {"enable": False},
    "nativeNetworkId": "net-fake-native",
    "tagNetworkIds": [],
    "untagNetworkIds": ["net-fake-native"],
}


class FakeLanController(FakeOmadaController):
    """The read fake, plus the LAN writes of a 6.3 controller."""

    def __init__(self) -> None:
        super().__init__()
        self.networks: dict[str, dict[str, Any]] = {}
        self.profiles: dict[str, dict[str, Any]] = {}
        self.made = 0
        self.network_reads_fail = False
        self.network_pages_stop_after: int | None = None

    def _new_id(self) -> str:
        self.made += 1
        return f"obj-fake-{self.made}"

    async def handler(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET" or not request.url.path.startswith(f"{API}/sites/"):
            return await super().handler(request)
        self.requests.append(request)
        sid = request.headers.get("cookie", "").partition("TPOMADA_SESSIONID=")[2]
        sid = sid.split(";")[0]
        if sid not in self.sessions or self.sessions[sid] != request.headers.get("Csrf-Token"):
            return httpx.Response(302, headers={"location": f"/{CID}/login"})
        body = json.loads(request.content) if request.content else None
        return self.write(request.method, request.url.path.removeprefix(API), body)

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == NETS:
            if self.network_reads_fail:
                return _err(-1001, "Invalid request parameters.")
            page = _page(list(self.networks.values()), params)
            stop = self.network_pages_stop_after
            if stop is not None and int(params["currentPage"]) > stop:
                page["data"] = []  # the controller says there is more, and sends none
            return _ok(page)
        if path == PROFILES:
            return _ok(_page(list(self.profiles.values()), params))
        if path.startswith(PROFILES + "/"):
            row = self.profiles.get(path.rsplit("/", 1)[1])
            return _ok(row) if row else _err(-1001, "Invalid request parameters.")
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if "/profileOverrides" in path:
            return _err(-1600, "Unsupported request path.")
        if path == NETS and method == "POST":
            refused = self._network_refusal(body)
            if refused:
                return refused
            nid = self._new_id()
            self.networks[nid] = self._network_row(nid, body)
            return _ok({"id": nid})
        if path.startswith(NETS + "/"):
            nid = path.rsplit("/", 1)[1]
            if nid not in self.networks:
                return _err(-1001, "Invalid request parameters.")
            if method == "DELETE":
                del self.networks[nid]
                return _ok(None)
            refused = self._network_refusal(body)
            if refused:
                return refused
            self.networks[nid] = self._network_row(nid, body)
            return _ok(None)
        if path == PROFILES and method == "POST":
            if set(PROFILE) - set(body):
                return _err(-1001, "must not be null\n")
            pid = self._new_id()
            self.profiles[pid] = {**body, "id": pid, "site": SITE, "resource": 0}
            return _ok({"id": pid})
        if path.startswith(PROFILES + "/"):
            pid = path.rsplit("/", 1)[1]
            if pid not in self.profiles:
                return _err(-1001, "Invalid request parameters.")
            if method == "DELETE":
                del self.profiles[pid]
                return _ok(None)
            if set(PROFILE) - set(body):
                return _err(-1001, "must not be null\n" * len(set(PROFILE) - set(body)))
            self.profiles[pid] = {**body, "id": pid, "site": SITE, "resource": 0}
            return _ok(None)
        return _err(-1600, "Unsupported request path.")

    @staticmethod
    def _network_refusal(body: dict[str, Any]) -> httpx.Response | None:
        if "purpose" not in body:
            return _err(-1001, "must not be null\n")
        if "igmpSnoopEnable" not in body:
            return _err(-1001, "Parameter [igmpSnoopEnable] should not be null.\n")
        if "vlan" not in body:
            return _err(-1001, "Invalid request parameters.")
        if body.get("dhcpGuard") == {}:
            return _err(-1001, "must not be null\n")
        return None

    @staticmethod
    def _network_row(nid: str, body: dict[str, Any]) -> dict[str, Any]:
        sent = {k: v for k, v in body.items() if k in NETWORK_KEYS}
        return {**NETWORK_DEFAULTS, **sent, "id": nid, "site": SITE, "resource": 0}


@pytest.fixture(autouse=True)
def _forget_unsupported_endpoints():
    client_mod._UNSUPPORTED_ENDPOINTS.clear()
    yield
    client_mod._UNSUPPORTED_ENDPOINTS.clear()


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeLanController:
    ctrl = FakeLanController()

    def _build(*, base_url: str, verify: bool, timeout: Any, follow_redirects: bool, **_: Any):
        return httpx.AsyncClient(
            base_url=base_url,
            transport=httpx.MockTransport(ctrl.handler),
            follow_redirects=follow_redirects,
        )

    monkeypatch.setattr(client_mod, "build_async_client", _build)
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)
    return ctrl


async def _adapter() -> OmadaAdapter:
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    adapter._client = OmadaApiClient(
        OmadaClientConfig(
            host="omada.invalid",
            username="replay",
            password="replay",
            max_retries=1,
            retry_backoff=0.0,
            rate_limit_rpm=6000,
        )
    )
    await adapter._client.login()
    return adapter


@pytest.mark.parametrize(
    "call",
    [
        pytest.param(lambda a: a.create_vlan(3999, "cams", description="FreeSDN"), id="route"),
        pytest.param(lambda a: a.create_vlan({"vlanId": 3999, "name": "cams"}), id="body"),
    ],
)
async def test_a_vlan_is_created_the_way_6_3_takes_it(fake, call):
    """FreeSDN sent the tag as vlanId and no purpose: 6.3 refused every VLAN create."""
    adapter = await _adapter()

    result = await call(adapter)

    assert result.success, result.message
    [row] = fake.networks.values()
    assert (row["vlan"], row["name"], row["purpose"]) == (3999, "cams", "vlan")


async def test_a_vlan_rename_keeps_every_other_setting(fake):
    """A 6.3 PATCH replaces the network: a rename sent alone was refused, and one
    sent with only the required fields would have reset the rest."""
    fake.networks["net-a"] = FakeLanController._network_row(
        "net-a",
        {
            "name": "cams",
            "purpose": "vlan",
            "vlan": 30,
            "igmpSnoopEnable": True,
            "fastLeaveEnable": True,
            "mldSnoopEnable": True,
        },
    )
    adapter = await _adapter()

    result = await adapter.update_vlan("net-a", {"name": "cameras", "description": "d"})

    assert result.success, result.message
    row = fake.networks["net-a"]
    assert row["name"] == "cameras"
    assert (row["igmpSnoopEnable"], row["fastLeaveEnable"], row["mldSnoopEnable"]) == (
        True,
        True,
        True,
    )


async def test_a_vlan_update_sends_the_network_as_it_is_now(fake):
    """The row sent back is read fresh: a cached copy would undo a later change."""
    fake.networks["net-a"] = FakeLanController._network_row(
        "net-a", {"name": "cams", "purpose": "vlan", "vlan": 30, "igmpSnoopEnable": False}
    )
    adapter = await _adapter()
    assert [v["name"] for v in await adapter.get_vlans()] == ["cams"]  # now cached
    fake.networks["net-a"]["fastLeaveEnable"] = True  # changed on the controller since

    result = await adapter.update_vlan("net-a", {"name": "cameras"})

    assert result.success, result.message
    assert fake.networks["net-a"]["fastLeaveEnable"] is True


async def test_port_profiles_are_written_where_6_3_keeps_them(fake):
    """Create, update and delete went to profileOverrides, which 6.3 answers -1600."""
    adapter = await _adapter()

    created = await adapter.create_port_profile(dict(PROFILE))
    assert created.success, created.message
    [pid] = fake.profiles

    updated = await adapter.update_port_profile(pid, {"poe": 1})
    assert updated.success, updated.message
    assert fake.profiles[pid]["poe"] == 1
    assert fake.profiles[pid]["spanningTreeSetting"] == PROFILE["spanningTreeSetting"]
    assert fake.profiles[pid]["name"] == "cams"

    deleted = await adapter.delete_port_profile(pid)
    assert deleted.success, deleted.message
    assert fake.profiles == {}
    assert fake.paths("/profileOverrides") == []


@pytest.mark.parametrize("purpose", ["guest", "iot", "general", "VLAN"])
async def test_freesdn_purposes_become_an_omada_vlan(fake, purpose):
    """Omada knows interface and vlan; reconciliation sends FreeSDN's purposes."""
    adapter = await _adapter()

    result = await adapter.create_vlan({"vlan_id": 40, "name": "guests", "purpose": purpose})

    assert result.success, result.message
    [row] = fake.networks.values()
    assert row["purpose"] == "vlan"


async def test_a_vlan_named_by_tag_is_the_one_the_controller_has_now(fake):
    """The tag is looked up fresh: a cached list could name a network retagged since."""
    fake.networks["net-a"] = FakeLanController._network_row(
        "net-a", {"name": "old", "purpose": "vlan", "vlan": 30, "igmpSnoopEnable": False}
    )
    adapter = await _adapter()
    assert [v["vlan_id"] for v in await adapter.get_vlans()] == [30]  # now cached
    fake.networks["net-a"]["vlan"] = 31  # retagged on the controller since
    fake.networks["net-b"] = FakeLanController._network_row(
        "net-b", {"name": "new", "purpose": "vlan", "vlan": 30, "igmpSnoopEnable": False}
    )

    renamed = await adapter.update_vlan("30", {"name": "renamed"})
    assert renamed.success, renamed.message
    assert (fake.networks["net-a"]["name"], fake.networks["net-b"]["name"]) == ("old", "renamed")

    deleted = await adapter.delete_vlan(30)
    assert deleted.success, deleted.message
    assert list(fake.networks) == ["net-a"]


async def test_a_vlan_delete_that_cannot_read_the_networks_is_not_absent(fake):
    fake.networks["net-a"] = FakeLanController._network_row(
        "net-a", {"name": "cams", "purpose": "vlan", "vlan": 30, "igmpSnoopEnable": False}
    )
    adapter = await _adapter()
    fake.network_reads_fail = True

    result = await adapter.delete_vlan(30)

    assert not result.success
    assert "net-a" in fake.networks


async def test_a_partial_nested_profile_change_keeps_its_siblings(fake):
    """A change to one spanning-tree setting keeps the others."""
    adapter = await _adapter()
    assert (await adapter.create_port_profile(dict(PROFILE))).success
    [pid] = fake.profiles

    result = await adapter.update_port_profile(pid, {"spanningTreeSetting": {"priority": 4096}})

    assert result.success, result.message
    assert fake.profiles[pid]["spanningTreeSetting"] == {"priority": 4096, "edgePort": False}


async def test_a_profile_write_is_seen_by_the_next_read(fake):
    adapter = await _adapter()
    client = adapter._client
    assert [p["name"] for p in await client.get_port_profiles(SITE)] == []  # now cached

    assert (await adapter.create_port_profile(dict(PROFILE))).success

    assert [p["name"] for p in await client.get_port_profiles(SITE)] == ["cams"]


async def test_a_vlan_on_a_page_not_read_is_not_absent(fake):
    """A delete by tag reads the whole list or fails: the shared paged read stopped at an
    empty page (or after 20 pages) and the delete said "already absent"."""
    for n in range(150):
        nid = f"net-{n:03d}"
        fake.networks[nid] = FakeLanController._network_row(
            nid, {"name": f"v{n}", "purpose": "vlan", "vlan": 100 + n, "igmpSnoopEnable": False}
        )
    fake.network_pages_stop_after = 1
    adapter = await _adapter()

    result = await adapter.delete_vlan(240)  # on page 2

    assert not result.success
    assert "net-140" in fake.networks
