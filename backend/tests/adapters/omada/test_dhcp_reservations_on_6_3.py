"""Omada 6.3's DHCP reservations (lab 6.3.0.111, 2026-12-15).

6.3 keeps the site's reservations in one paged list at ``setting/service/dhcp``, each
naming its ``netId``, makes one by POST there with ``mac``, ``ip``, ``netId``, ``status``
and ``description`` and answers its id. It rewrites a MAC to AA-BB-CC-DD-EE-FF, keeps an
IP outside the network, answers "Success" to another key and drops it, and deletes a
reservation only by its MAC: a DELETE by its id answers "Success" and deletes nothing.
FreeSDN read and wrote ``lan/networks/{id}/dhcpReservations``, which 6.3 answers with
-1600, and its reader took every reservation as turned on."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError, OmadaNotFoundError
from app.services.adapter_staging import outcome_is_unknown
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_profile_reads_on_6_3 import SETTING, FakeProfilesController
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

HOME = f"{SETTING}/service/dhcp"
NET = "net-1"
OLDER = f"{SETTING}/lan/networks/{NET}/dhcpReservations"
NETWORKS = [
    {"id": NET, "name": "Default", "gatewaySubnet": "192.168.0.1/24"},
    {"id": "net-2", "name": "Lab", "gatewaySubnet": "10.20.0.1/24"},
]
MAC = "02-00-00-AA-BB-01"


class FakeDhcpController(FakeProfilesController):
    """A 6.3 controller's DHCP reservations, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.reservations: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True
        self.deletes = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path == HOME:
            rows = [copy.deepcopy(r) for r in self.reservations.values()]
            return _ok({**_page(rows, params), "netNameToIdMap": {}})
        if not self.older and path == f"{SETTING}/lan/networks":
            return _ok(_page(copy.deepcopy(NETWORKS), params))
        if self.older and path == OLDER:
            return _ok({"data": [{"id": "old-1", "mac": MAC, "ip": "192.168.0.9"}]})
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        if self.older:
            return _ok(None) if path.startswith(OLDER) else _err(*UNSUPPORTED)
        if not path.startswith(HOME):
            return super().write(method, path, body)
        if method == "DELETE":
            mac = path.rsplit("/", 1)[1]
            if self.deletes:
                self.reservations = {k: r for k, r in self.reservations.items() if r["mac"] != mac}
            return _ok(None)
        if method != "POST":
            return _err(*UNSUPPORTED)
        if any(r["mac"] == body["mac"] for r in self.reservations.values()):
            return _err(-34515, "This MAC address conflicts with an existing DHCP Reservation.")
        rid = f"r-{len(self.reservations) + 1}"
        row = {k: body[k] for k in ("mac", "ip", "netId", "status", "description") if k in body}
        if not self.keeps:
            row.pop("description", None)
        self.reservations[rid] = {
            "id": rid,
            "name": body["mac"],
            "exportToIpMacBinding": True,
            "options": [],
            **row,
        }
        return _ok(rid)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeDhcpController:
    ctrl = FakeDhcpController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeDhcpController:
    ctrl = FakeDhcpController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_a_reservation_is_made_read_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_dhcp_reservation(
        SITE, NET, {"mac": "02:00:00:aa:bb:01", "ip": "192.168.0.201", "description": "lab"}
    )
    assert made == {"id": "r-1"}
    assert fake.sent[-1] == (
        "POST",
        HOME,
        {"mac": MAC, "ip": "192.168.0.201", "netId": NET, "status": True, "description": "lab"},
    )
    assert [r["id"] for r in await client.get_dhcp_reservations(SITE, NET)] == ["r-1"]
    assert await client.get_dhcp_reservations(SITE, "net-2") == []

    await client.delete_dhcp_reservation(SITE, NET, "r-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/{MAC}")
    assert await client.get_dhcp_reservations(SITE, NET) == []


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({"mac": MAC, "ip": "192.168.0.201", "exportToIpMacBinding": False}, "it named export"),
        ({"mac": "02-00-00-AA-BB", "ip": "192.168.0.201"}, "needs a MAC address"),
        ({"mac": MAC, "ip": "192.168.0.300"}, "needs an IPv4 address"),
        ({"mac": MAC, "ip": "10.9.9.9"}, r"outside network Default \(192.168.0.1/24\)"),
        ({"mac": MAC, "ip": "192.168.0.201", "status": "on"}, "status is true or false"),
        ({"mac": MAC, "ip": "192.168.0.201", "description": ""}, "description text"),
    ],
)
async def test_a_reservation_6_3_would_drop_part_of_or_never_serve_is_refused_first(
    fake, config, why
):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_dhcp_reservation(SITE, NET, config)
    with pytest.raises(OmadaNotFoundError, match="Network net-9"):
        await client.create_dhcp_reservation(SITE, "net-9", {"mac": MAC, "ip": "10.1.1.1"})
    assert fake.sent == []


async def test_a_delete_the_controller_answers_but_does_not_do_is_a_failure(fake):
    client = (await _adapter())._client
    await client.create_dhcp_reservation(SITE, NET, {"mac": MAC, "ip": "192.168.0.201"})
    fake.deletes = False

    with pytest.raises(OmadaApiError, match="still holds it"):
        await client.delete_dhcp_reservation(SITE, NET, "r-1")


async def test_a_delete_its_list_cannot_confirm_is_a_failure(fake):
    client = (await _adapter())._client
    await client.create_dhcp_reservation(SITE, NET, {"mac": MAC, "ip": "192.168.0.201"})
    route = fake.route

    def gone_after_delete(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == HOME and any(method == "DELETE" for method, _p, _b in fake.sent):
            return _err(*UNSUPPORTED)
        return route(path, params)

    fake.route = gone_after_delete  # type: ignore[method-assign]

    with pytest.raises(OmadaApiError, match="could not be read again") as raised:
        await client.delete_dhcp_reservation(SITE, NET, "r-1")
    assert outcome_is_unknown(raised.value)  # may have been made (12-19 review)


async def test_a_list_answered_without_its_rows_confirms_no_delete(fake):
    """A list read that answers "Success" with no result reads as no rows: it must not
    confirm a delete."""
    client = (await _adapter())._client
    await client.create_dhcp_reservation(SITE, NET, {"mac": MAC, "ip": "192.168.0.201"})
    fake.deletes = False
    route = fake.route

    def empty_after_delete(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == HOME and any(method == "DELETE" for method, _p, _b in fake.sent):
            return _ok(None)
        return route(path, params)

    fake.route = empty_after_delete  # type: ignore[method-assign]

    with pytest.raises(OmadaApiError, match="without its rows"):
        await client.delete_dhcp_reservation(SITE, NET, "r-1")


async def test_the_network_list_keeps_its_rows_when_the_site_list_refuses(fake):
    """A firmware that refuses the site list (not "unsupported") and serves the older
    per-network list: that list's rows name no network and are this network's."""
    client = (await _adapter())._client
    route = fake.route

    def site_list_refused(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == HOME:
            return _err(-1001, "Invalid request parameters.")
        if path == OLDER:
            return _ok({"data": [{"id": "old-1", "mac": MAC, "ip": "192.168.0.9"}]})
        return route(path, params)

    fake.route = site_list_refused  # type: ignore[method-assign]

    assert [r["id"] for r in await client.get_dhcp_reservations(SITE, NET)] == ["old-1"]


async def test_a_6_3_row_that_names_no_network_is_no_networks(fake):
    client = (await _adapter())._client
    fake.reservations["r-9"] = {"id": "r-9", "mac": MAC, "ip": "192.168.0.9", "status": True}

    assert await client.get_dhcp_reservations(SITE, NET) == []
    assert await client.get_dhcp_reservations(SITE, "net-2") == []


async def test_every_page_of_a_long_list_is_read(fake):
    """FreeSDN read at most 10 pages of 100 rows and said nothing of the rest."""
    client = (await _adapter())._client
    for i in range(1001):
        fake.reservations[f"r-{i}"] = {
            "id": f"r-{i}",
            "mac": f"02-00-00-AA-{i // 256:02X}-{i % 256:02X}",
            "ip": "192.168.0.9",
            "netId": NET,
            "status": True,
        }

    assert len(await client.get_dhcp_reservations(SITE, NET)) == 1001


async def test_a_list_longer_than_freesdn_reads_is_refused_not_cut(fake):
    client = (await _adapter())._client
    route = fake.route
    row = {"id": "r-x", "mac": MAC, "ip": "192.168.0.9", "netId": NET}

    def endless(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == HOME:
            page = int(params["currentPage"])
            return _ok(
                {
                    "totalRows": 6000,
                    "currentPage": page,
                    "currentSize": 100,
                    # Each row its own: a row given twice is refused on its own.
                    "data": [row | {"id": f"r-{page}-{n}"} for n in range(100)],
                }
            )
        return route(path, params)

    fake.route = endless  # type: ignore[method-assign]

    with pytest.raises(OmadaApiError, match="holds 6000 rows"):
        await client.get_dhcp_reservations(SITE, NET)


async def test_a_create_on_a_list_at_the_read_bound_is_refused_first(fake):
    """A create on a list already holding the 5,000 rows FreeSDN reads whole would make
    a row it could not read back, and report a create the controller made as failed."""
    client = (await _adapter())._client
    route = fake.route
    row = {"id": "r-x", "mac": MAC, "ip": "192.168.0.9", "netId": NET}

    def full(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == HOME:
            page = int(params["currentPage"])
            return _ok(
                {
                    "totalRows": 5000,
                    "currentPage": page,
                    "currentSize": 100,
                    # Each row its own: a row given twice is refused on its own.
                    "data": [row | {"id": f"r-{page}-{n}"} for n in range(100)],
                }
            )
        return route(path, params)

    fake.route = full  # type: ignore[method-assign]

    with pytest.raises(OmadaApiError, match="holds 5000 rows, the most FreeSDN reads back"):
        await client.create_dhcp_reservation(
            SITE, NET, {"mac": "02-00-00-AA-BB-02", "ip": "192.168.0.202"}
        )
    assert fake.sent == []


async def test_a_reservation_of_another_network_is_not_deleted(fake):
    client = (await _adapter())._client
    await client.create_dhcp_reservation(SITE, NET, {"mac": MAC, "ip": "192.168.0.201"})
    sent = len(fake.sent)

    with pytest.raises(OmadaNotFoundError, match="not found in network net-2"):
        await client.delete_dhcp_reservation(SITE, "net-2", "r-1")
    assert len(fake.sent) == sent


async def test_a_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: description"):
        await client.create_dhcp_reservation(
            SITE, NET, {"mac": MAC, "ip": "192.168.0.201", "description": "lab"}
        )


async def test_the_reader_takes_6_3s_status_and_network(fake):
    adapter = await _adapter()
    await adapter._client.create_dhcp_reservation(
        SITE, NET, {"mac": MAC, "ip": "192.168.0.201", "status": False}
    )

    (reservation,) = await adapter.get_dhcp_reservations(NET)

    assert reservation["enabled"] is False
    assert (reservation["mac_address"], reservation["ip_address"]) == (MAC, "192.168.0.201")
    assert reservation["network_id"] == NET


async def test_a_firmware_without_the_6_3_home_keeps_the_older_paths(older):
    client = (await _adapter())._client
    body = {"mac": MAC, "ip": "192.168.0.9"}

    assert [r["id"] for r in await client.get_dhcp_reservations(SITE, NET)] == ["old-1"]
    await client.create_dhcp_reservation(SITE, NET, body)
    await client.delete_dhcp_reservation(SITE, NET, "old-1")

    assert older.sent == [("POST", OLDER, body), ("DELETE", f"{OLDER}/old-1", None)]
