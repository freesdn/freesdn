# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An edit of a UniFi network's subnet reaches the controller (E381).

The networks tab names it ``subnet``; the controller's networkconf has ``ip_subnet``, and
it takes an unknown key without an error, so the change was shown as applied and the
network kept its old subnet.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from app.adapters.exceptions import AdapterError, AdapterRefusedError
from app.adapters.unifi.adapter import UniFiAdapter
from app.services.adapter_unifi_networks import GatewayUniFiNetworksService

NETWORK = "65a000000000000000000002"


def _staged(payload: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    service = GatewayUniFiNetworksService.__new__(GatewayUniFiNetworksService)
    return service.prepare_staged_change(
        feature="unifi.networks.update", operation="update", payload=payload, target_id=NETWORK
    )


def test_the_subnet_is_staged_under_the_controllers_name() -> None:
    """E381: what the operator reviews is what is sent."""
    payload, target = _staged({"site": "default", "name": "Guests", "subnet": "198.51.100.1/24"})

    assert target == NETWORK
    assert payload == {"site": "default", "name": "Guests", "ip_subnet": "198.51.100.1/24"}


def test_an_edit_without_a_subnet_is_staged_as_it_is() -> None:
    assert _staged({"site": "default", "name": "Guests"})[0] == {
        "site": "default",
        "name": "Guests",
    }


@pytest.mark.parametrize("name", ["subnet", "ip_subnet"])
async def test_the_apply_sends_ip_subnet_for_a_change_staged_before_too(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """E381: a change an earlier version staged is still waiting under the page's name."""
    sent: list[Any] = []

    class _Client:
        async def update_network(self, *args: Any, force: bool) -> dict[str, Any]:
            sent.append((*args, force))
            return {}

    async def _controller(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace()

    async def _adapter(*_args: Any) -> Any:
        return _Client()

    service = GatewayUniFiNetworksService.__new__(GatewayUniFiNetworksService)
    monkeypatch.setattr(service, "_resolve_controller_or_gateway", _controller)
    monkeypatch.setattr(service, "_get_adapter", _adapter)
    change = SimpleNamespace(
        controller_id="c",
        organization_id="o",
        feature="unifi.networks.update",
        operation="update",
        target_id=NETWORK,
        payload={"site": "default", name: "198.51.100.1/24"},
    )

    await service.build_applier(change)(change)

    assert sent == [("default", NETWORK, {"ip_subnet": "198.51.100.1/24"}, True)]


async def _edited(change: dict[str, Any], **stored: Any) -> dict[str, Any]:
    """What an edit of a network with a DHCP range sends to the controller."""
    return (await _applied(change, **stored))[0]


async def _applied(change: dict[str, Any], **stored: Any) -> tuple[dict[str, Any], str | None]:
    """The same, and what the change tells the person who applied it."""
    row = {
        "_id": NETWORK,
        "ip_subnet": "192.168.1.1/24",
        "dhcpd_enabled": True,
        "dhcpd_start": "192.168.1.6",
        "dhcpd_stop": "192.168.1.254",
        **stored,
    }
    adapter = UniFiAdapter(host="192.0.2.1", username="admin", password="x", verify_ssl=False)
    adapter._verify_site_owned = AsyncMock()  # type: ignore[method-assign]
    adapter._api.get_networks = AsyncMock(return_value={"data": [{"_id": "other"}, row]})  # type: ignore[method-assign]
    sent = AsyncMock(return_value={"data": []})
    adapter._api.update_network = sent  # type: ignore[method-assign]
    with patch("app.adapters.unifi.adapter._is_adapter_read_only", lambda: False):
        try:
            answer = await adapter.update_network("default", NETWORK, change, force=True)
        except AdapterError:
            sent.assert_not_awaited()
            raise
    (_network, body) = sent.await_args.args
    # The page shows the message of an answer that holds these two and nothing else.
    if "message" not in answer:
        assert answer == {"data": []}
        return body, None
    assert answer.keys() == {"data", "message"} and answer["data"] == {"data": []}
    return body, answer["message"]


@pytest.mark.parametrize(
    ("subnet", "start", "stop"),
    [
        ("10.0.5.1/24", "10.0.5.6", "10.0.5.254"),
        ("10.0.5.1/26", "10.0.5.6", "10.0.5.62"),
        ("192.168.0.1/16", None, None),
    ],
    ids=["moved", "to-a-smaller-one", "still-inside"],
)
async def test_a_new_subnet_takes_the_dhcp_range_along(
    subnet: str, start: str | None, stop: str | None
) -> None:
    """E1068: the DHCP server went on with addresses of the old subnet."""
    body = await _edited({"ip_subnet": subnet})

    assert body["ip_subnet"] == subnet
    assert (body.get("dhcpd_start"), body.get("dhcpd_stop")) == (start, stop)


async def test_a_range_named_with_the_subnet_is_the_one_sent() -> None:
    change = {"ip_subnet": "10.0.5.1/24", "dhcpd_start": "10.0.5.100", "dhcpd_stop": "10.0.5.150"}

    assert await _edited(change) == change


async def test_a_range_with_no_place_in_the_new_subnet_is_refused_unsent() -> None:
    """E1068: only the operator knows which addresses it may be."""
    with pytest.raises(AdapterRefusedError, match="name the new range"):
        await _edited({"ip_subnet": "10.0.5.1/28"}, dhcpd_start="192.168.1.100")

    off = await _edited(
        {"ip_subnet": "10.0.5.1/28"}, dhcpd_start="192.168.1.100", dhcpd_enabled=False
    )
    assert off == {"ip_subnet": "10.0.5.1/28"}


async def test_a_network_without_a_range_gets_none() -> None:
    row = {"ip_subnet": None, "dhcpd_start": None, "dhcpd_stop": None, "dhcpd_enabled": False}

    assert await _edited({"ip_subnet": "10.0.5.1/24"}, **row) == {"ip_subnet": "10.0.5.1/24"}


async def test_the_change_says_that_the_range_moved() -> None:
    """E1068, review: the operator changed a subnet, and the DHCP range with it unasked."""
    _body, note = await _applied({"ip_subnet": "10.0.5.1/24"})

    assert note == "The network's DHCP range moved with the subnet: 10.0.5.6 to 10.0.5.254"
    assert (await _applied({"ip_subnet": "192.168.0.1/16"}))[1] is None
    assert (await _applied({"name": "Guests"}))[1] is None


async def test_a_range_left_behind_by_an_earlier_version_does_not_stop_an_edit() -> None:
    """E1068, review: it was outside the network's subnet already, so it has no place to move
    from, and the page has no field to name a new one: every new subnet was refused."""
    old = {"dhcpd_start": "172.16.9.6", "dhcpd_stop": "172.16.9.254"}
    body, note = await _applied({"ip_subnet": "10.0.5.1/24"}, **old)

    assert body == {"ip_subnet": "10.0.5.1/24"}
    assert note is not None and "set a range inside 10.0.5.0/24 on the controller" in note
    off = await _applied({"ip_subnet": "10.0.5.1/24"}, **old, dhcpd_enabled=False)
    assert off == ({"ip_subnet": "10.0.5.1/24"}, None)
    # The subnet the range belongs to: nothing to say.
    assert await _applied({"ip_subnet": "172.16.9.1/24"}, **old) == (
        {"ip_subnet": "172.16.9.1/24"},
        None,
    )


@pytest.mark.parametrize(
    ("change", "stored"),
    [
        ({"dhcpd_start": "10.0.5.100"}, {"dhcpd_stop": "192.168.1.50"}),
        ({"dhcpd_stop": "10.0.5.5"}, {}),
        ({"dhcpd_start": "10.0.5.100"}, {"dhcpd_start": "172.16.9.6", "dhcpd_stop": "172.16.9.9"}),
    ],
    ids=["start-after-the-old-stop", "stop-before-the-old-start", "other-end-left-behind"],
)
async def test_one_end_that_does_not_fit_the_other_is_refused_unsent(
    change: dict[str, Any], stored: dict[str, Any]
) -> None:
    """E1068, review: the other end moved alone, and the range ended before it began."""
    with pytest.raises(AdapterRefusedError, match="name the new range"):
        await _edited({"ip_subnet": "10.0.5.1/24", **change}, **stored)


async def test_one_end_named_with_the_subnet_takes_the_other_along() -> None:
    body, note = await _applied({"ip_subnet": "10.0.5.1/24", "dhcpd_start": "10.0.5.100"})

    assert (body["dhcpd_start"], body["dhcpd_stop"]) == ("10.0.5.100", "10.0.5.254")
    assert note is not None and note.endswith("10.0.5.100 to 10.0.5.254")
