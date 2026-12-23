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

import pytest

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
