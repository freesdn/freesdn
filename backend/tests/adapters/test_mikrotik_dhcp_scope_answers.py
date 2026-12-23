# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E527: a MikroTik DHCP scope hands out the DNS servers, domain and lease time asked for.

Each is judged by itself: None is what nobody set, an empty list or name takes back what
an earlier distribution wrote. The adapter failed on a lease time of None,
dropped the empty ones, and answered "already exists" for a scope that is there without a
look at any of the three. DNS servers and domain are on the DHCP network, the lease time on
the server.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.base import OUTCOME_UNKNOWN, already_existed
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.modules.gateway.services.distribution_service import _left_in_place
from tests.adapters.test_mikrotik_dhcp_scope_leftovers import NETWORK, POOL, _adapter

SERVER = {
    ".id": "*S",
    "name": "FreeSdn_vlan3992",
    "interface": "fsdn-e2e-chr",
    "address-pool": "FreeSdn_vlan3992_pool",
    "lease-time": "2h",
}
ANSWERING = {**NETWORK, "dns-server": "192.0.2.53,198.51.100.53", "domain": "iot.example.test"}
NOTHING_SAID = {"dns_servers": None, "domain_name": None, "lease_time": None}

SERVERS = {"unset": None, "cleared": [], "set": ["192.0.2.54"]}
DOMAINS = {"unset": None, "cleared": "", "set": "new.example.test"}


async def _create(adapter: MikroTikAdapter, **asked: Any) -> Any:
    return await adapter.create_dhcp_scope(
        "vlan3992",
        "10.239.92.100",
        "10.239.92.150",
        gateway="10.239.92.1",
        subnet="10.239.92.0/24",
        **asked,
    )


def _there(
    *, server: dict[str, Any] = SERVER, network: dict[str, Any] = ANSWERING
) -> tuple[MikroTikAdapter, MagicMock]:
    adapter, api = _adapter(pools=[POOL], networks=[network])
    api.get_dhcp_servers = AsyncMock(return_value=[server])
    api.update_dhcp_server = AsyncMock(return_value={})
    return adapter, api


def _sent(api: MagicMock) -> list[tuple[str, dict[str, Any]]]:
    calls = [*api.update_dhcp_network.await_args_list, *api.update_dhcp_server.await_args_list]
    return [call.args for call in calls]


@pytest.mark.parametrize("domain", DOMAINS)
@pytest.mark.parametrize("servers", SERVERS)
async def test_a_new_scope_is_sent_only_what_has_a_value(servers: str, domain: str) -> None:
    """E527: a new scope has nothing to clear."""
    adapter, api = _adapter(pools=[], networks=[])
    result = await _create(adapter, dns_servers=SERVERS[servers], domain_name=DOMAINS[domain])
    assert result.success, result.error
    network = api.add_dhcp_network.await_args.args[0]
    assert network.get("dns-server") == ("192.0.2.54" if servers == "set" else None)
    assert network.get("domain") == ("new.example.test" if domain == "set" else None)


@pytest.mark.parametrize("domain", DOMAINS)
@pytest.mark.parametrize("servers", SERVERS)
async def test_servers_and_domain_are_each_judged_by_itself(servers: str, domain: str) -> None:
    """E527: on a scope that is there, None keeps what it has, empty clears it, and a value
    is set, in every pair. Nothing was written, and the step was done."""
    values: dict[str, Any] = {}
    if servers != "unset":
        values["dns-server"] = "192.0.2.54" if servers == "set" else ""
    if domain != "unset":
        values["domain"] = "new.example.test" if domain == "set" else ""

    adapter, api = _there()
    result = await _create(adapter, dns_servers=SERVERS[servers], domain_name=DOMAINS[domain])
    assert result.success and already_existed(result), result
    assert _sent(api) == ([("*N", values)] if values else [])

    # The server alone was removed on the router: its network is taken up the same way.
    adapter, api = _adapter(pools=[POOL], networks=[ANSWERING])
    result = await _create(adapter, dns_servers=SERVERS[servers], domain_name=DOMAINS[domain])
    assert result.success and not already_existed(result), result
    assert _sent(api) == ([("*N", values)] if values else [])


@pytest.mark.parametrize("asked", [{}, NOTHING_SAID], ids=["left out", "None"])
async def test_a_lease_time_nobody_set_is_a_day_on_a_new_scope_only(asked: dict[str, Any]) -> None:
    """E527: a new scope got RouterOS's 30 minutes where the VLAN page says a day. A scope
    that is there keeps the one it has."""
    adapter, api = _adapter(pools=[], networks=[])
    result = await _create(adapter, **asked)
    assert result.success, result.error
    assert api.add_dhcp_server.await_args.args[0].get("lease-time") == "24h"

    adapter, api = _there()
    result = await _create(adapter, **asked)
    assert result.success and already_existed(result), result
    assert _sent(api) == [] and _left_in_place(result) is None


async def test_a_lease_time_is_sent_whole() -> None:
    """E527: 90 minutes went out as one hour."""
    adapter, api = _adapter(pools=[], networks=[])
    assert (await _create(adapter, lease_time=5400)).success
    assert api.add_dhcp_server.await_args.args[0]["lease-time"] == "90m"

    adapter, api = _there()
    result = await _create(adapter, lease_time=5400)
    assert _sent(api) == [("*S", {"lease-time": "90m"})]
    assert "lease time now 90m (before: 2h)" in (_left_in_place(result) or "")


async def test_the_step_says_what_was_changed_on_a_scope_that_was_there() -> None:
    """It was there before, so an undo of this step must not delete it."""
    adapter, api = _there()
    result = await _create(adapter, dns_servers=[], domain_name="new.example.test")
    note = _left_in_place(result) or ""
    assert "DNS servers now none set (before: 192.0.2.53,198.51.100.53)" in note
    assert "domain now new.example.test (before: iot.example.test)" in note
    assert note in result.message


async def test_a_new_range_and_new_answers_go_out_in_one_step() -> None:
    """E213, E527: the range of FreeSDN's own scope and what it tells its clients are both
    brought to what is asked for, and the step names every one of them."""
    adapter, api = _adapter(
        pools=[{**POOL, "ranges": "10.239.92.10-10.239.92.20"}], networks=[ANSWERING]
    )
    api.get_dhcp_servers = AsyncMock(return_value=[SERVER])
    api.update_dhcp_server = AsyncMock(return_value={})
    result = await _create(
        adapter, dns_servers=["192.0.2.54"], domain_name="", lease_time=86400
    )
    assert result.success and already_existed(result), result
    api.update_ip_pool.assert_awaited_once_with(
        "*P", {"ranges": "10.239.92.100-10.239.92.150"}, force=False
    )
    assert _sent(api) == [
        ("*N", {"dns-server": "192.0.2.54", "domain": ""}),
        ("*S", {"lease-time": "24h"}),
    ]
    api.add_dhcp_server.assert_not_awaited()
    note = _left_in_place(result) or ""
    for said in (
        "range now 10.239.92.100-10.239.92.150 (before: 10.239.92.10-10.239.92.20)",
        "DNS servers now 192.0.2.54 (before: 192.0.2.53,198.51.100.53)",
        "domain now none set (before: iot.example.test)",
        "lease time now 24h (before: 2h)",
    ):
        assert said in note
    assert result.data["cleared"] == ["domain_name", "lease_time"]


async def test_the_range_of_someone_elses_server_is_left() -> None:
    """E213: also of a server with FreeSDN's name that somebody gave another pool."""
    for server in ({**SERVER, "name": "office"}, {**SERVER, "address-pool": "office"}):
        adapter, api = _adapter(
            pools=[{**POOL, "ranges": "10.239.92.10-10.239.92.20"}], networks=[ANSWERING]
        )
        api.get_dhcp_servers = AsyncMock(return_value=[server])
        result = await _create(adapter)
        assert result.success and already_existed(result), result
        api.update_ip_pool.assert_not_awaited()


async def test_the_same_answers_again_write_nothing() -> None:
    """RouterOS says 7200 seconds as ``2h``, and a cleared field as absent."""
    adapter, api = _there()
    same = {"dns_servers": ["192.0.2.53", "198.51.100.53"], "domain_name": "iot.example.test"}
    result = await _create(adapter, **same, lease_time=7200)
    assert _sent(api) == [] and _left_in_place(result) is None

    adapter, api = _there(network=NETWORK)
    result = await _create(adapter, dns_servers=[], domain_name="")
    assert _sent(api) == [] and _left_in_place(result) is None


@pytest.mark.parametrize(
    ("rows", "sent"),
    [
        ({"server": {**SERVER, "name": "office"}}, []),
        ({"network": {**ANSWERING, "comment": "by hand"}}, [("*S", {"lease-time": "1h"})]),
    ],
    ids=["the server", "the network"],
)
async def test_what_someone_else_made_is_left_and_the_step_says_so(
    rows: dict[str, Any], sent: list[tuple[str, dict[str, Any]]]
) -> None:
    adapter, api = _there(**rows)
    result = await _create(adapter, dns_servers=["192.0.2.54"], lease_time=3600)
    assert result.success and _sent(api) == sent
    note = _left_in_place(result) or ""
    assert "left as it is" in note
    assert "DNS servers 192.0.2.53,198.51.100.53 (asked for: 192.0.2.54)" in note


#: How each value is cleared: a lease time has no empty value, a day takes another back.
CLEARS = {"dns_servers": [], "domain_name": "", "lease_time": 86400}
A_DAY = {**SERVER, "lease-time": "1d"}


@pytest.mark.parametrize("name", CLEARS)
@pytest.mark.parametrize(
    "scope",
    ["had them", "had none", "someone else's that had none", "its server was removed", "new"],
)
async def test_the_answer_names_what_the_scope_does_not_have_any_more(
    scope: str, name: str
) -> None:
    """E527: the distribution sends a clear again until the gateway says it did it, and
    the adapter never said so. Each stands for itself, and also when there was none."""
    by_hand = {**NETWORK, "comment": "by hand"}

    def _scope() -> MikroTikAdapter:
        return {
            "had them": lambda: _there(),
            "had none": lambda: _there(server=A_DAY, network=NETWORK),
            "someone else's that had none": lambda: _there(
                server={**A_DAY, "name": "office"}, network=by_hand
            ),
            "its server was removed": lambda: _adapter(pools=[POOL], networks=[ANSWERING]),
            "new": lambda: _adapter(pools=[], networks=[]),
        }[scope]()[0]

    result = await _create(_scope(), **CLEARS)
    assert result.success and result.data.get("cleared") == list(CLEARS), result
    result = await _create(_scope(), **{**NOTHING_SAID, name: CLEARS[name]})
    assert result.success and result.data.get("cleared") == [name], result


async def test_a_value_that_was_set_is_not_named_as_cleared() -> None:
    adapter, _ = _there()
    result = await _create(adapter, dns_servers=["192.0.2.54"], domain_name="", lease_time=3600)
    assert result.data.get("cleared") == ["domain_name"], result
    for asked in ({}, NOTHING_SAID, {"dns_servers": ["192.0.2.54"], "lease_time": 3600}):
        assert "cleared" not in (await _create(_there()[0], **asked)).data


@pytest.mark.parametrize(
    ("rows", "cleared", "kept"),
    [
        ({"server": {**SERVER, "name": "office"}}, [], ["DNS servers", "domain", "lease time"]),
        (
            {"network": {**ANSWERING, "comment": "by hand"}},
            ["lease_time"],
            ["DNS servers", "domain"],
        ),
        (
            {"network": {**NETWORK, "comment": "by hand", "domain": "iot.example.test"}},
            ["dns_servers", "lease_time"],
            ["domain"],
        ),
    ],
    ids=["the server", "the network", "the domain only"],
)
async def test_what_is_still_there_is_not_named_as_cleared(
    rows: dict[str, Any], cleared: list[str], kept: list[str]
) -> None:
    """E527: it goes out again, and the step says what was left."""
    result = await _create(_there(**rows)[0], **CLEARS)
    assert result.success and result.data.get("cleared") == cleared, result
    left = (_left_in_place(result) or "").partition("left as it is: ")[2]
    assert [part for part in ("DNS servers", "domain", "lease time") if part in left] == kept


async def test_a_network_someone_else_made_is_named_on_a_new_scope_too() -> None:
    """E527: the network of the subnet was left as it was, and the step said "created" and
    no more."""
    adapter, api = _adapter(pools=[], networks=[{**ANSWERING, "comment": "by hand"}])
    result = await _create(adapter, **{**CLEARS, "domain_name": "iot.example.test"})
    assert result.success and not already_existed(result) and _sent(api) == []
    assert result.data.get("cleared") == ["lease_time"]
    note = _left_in_place(result) or ""
    assert "DNS servers 192.0.2.53,198.51.100.53 (asked for: none set)" in note
    assert "domain" not in note and note in result.message


@pytest.mark.parametrize("server_there", [True, False], ids=["scope there", "network left"])
async def test_a_router_that_does_not_clear_a_value_is_said(server_there: bool) -> None:
    """RouterOS's own words ("invalid value") name neither the field nor that it stays."""
    adapter, api = _there() if server_there else _adapter(pools=[POOL], networks=[ANSWERING])
    api.update_dhcp_network = AsyncMock(side_effect=MikroTikAPIError("invalid value", 400))
    result = await _create(adapter, dns_servers=[], domain_name="")
    assert not result.success and result.error_code != OUTCOME_UNKNOWN, result
    assert "did not clear the DNS servers and the domain" in (result.error or "")
    assert "invalid value" in (result.error or "")
    api.add_dhcp_server.assert_not_awaited()


async def test_a_second_write_refused_does_not_read_as_nothing_changed() -> None:
    """The network was changed before the router refused the server's lease time."""
    adapter, api = _there()
    api.update_dhcp_server = AsyncMock(side_effect=MikroTikAPIError("no", 400))
    result = await _create(adapter, dns_servers=[], lease_time=3600)
    assert not result.success and result.error_code == OUTCOME_UNKNOWN, result
