# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A push's undo calls a plugin's two-argument removal as that plugin wrote it.

The undo of a site-to-site push names the service it wrote (``vpn_type``) so a gateway
removes only that one. It passed ``vpn_type=`` to every removal, and a plugin adapter
written to the older contract, ``remove_vpn_config(device_id, tunnel_id)``, failed its
undo with a TypeError, leaving the pushed side in place (gate 10, tracked Medium).
"""

from __future__ import annotations

import inspect
from typing import Any

from app.services import vpn_orchestration
from app.services.vpn_orchestration import _removal_made, _removal_service


class OldPlugin:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def remove_vpn_config(self, device_id: str, tunnel_id: str):
        self.calls.append((device_id, tunnel_id))
        return "removed"


class Current:
    async def remove_vpn_config(self, device_id, tunnel_id, vpn_type=None, *, made=()):
        return (vpn_type, made)


class TakesAnything:
    async def remove_vpn_config(self, device_id, tunnel_id, **kwargs):
        return kwargs


async def test_an_old_plugin_removal_is_called_with_its_two_arguments() -> None:
    plugin = OldPlugin()

    kwargs = _removal_made(plugin, ("id-1",), vpn_type="wireguard")
    result = await plugin.remove_vpn_config("aa:bb", "t1", **kwargs)

    assert kwargs == {}
    assert result == "removed"
    assert plugin.calls == [("aa:bb", "t1")]


async def test_a_current_removal_still_gets_the_service_and_the_ids() -> None:
    kwargs = _removal_made(Current(), ("id-1",), vpn_type="wireguard")

    assert kwargs == {"made": ("id-1",), "vpn_type": "wireguard"}
    assert await Current().remove_vpn_config("aa:bb", "t1", **kwargs) == ("wireguard", ("id-1",))


def test_a_removal_taking_any_keyword_gets_both() -> None:
    assert _removal_made(TakesAnything(), (), vpn_type="openvpn") == {
        "made": (),
        "vpn_type": "openvpn",
    }


def test_no_service_named_passes_none() -> None:
    assert "vpn_type" not in _removal_made(Current(), ())


class PositionalOnly:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    async def remove_vpn_config(self, device_id, tunnel_id, vpn_type=None, made=(), /):
        self.calls.append((device_id, tunnel_id, vpn_type, made))
        return "removed"


class PositionalOnlyWireGuard:
    async def remove_vpn_config(self, device_id, tunnel_id, made_wireguard=None, /, *, made=()):
        return (made_wireguard, made)


async def test_a_positional_only_parameter_is_not_passed_by_keyword() -> None:
    """12-17 review of c54 (E38): ``vpn_type`` named positional-only was still passed
    by keyword, and the undo failed with a TypeError, the pushed side left in place."""
    plugin = PositionalOnly()

    kwargs = _removal_made(plugin, ("id-1",), vpn_type="wireguard")
    args = _removal_service(plugin, "wireguard")
    result = await plugin.remove_vpn_config("aa:bb", "t1", *args, **kwargs)

    assert kwargs == {}
    assert result == "removed"
    # 12-19 review: it ran with None, every service, not the one the push wrote.
    assert plugin.calls == [("aa:bb", "t1", "wireguard", ())]


async def test_a_positional_only_wireguard_list_is_not_passed_by_keyword() -> None:
    plugin = PositionalOnlyWireGuard()

    kwargs = _removal_made(plugin, ("id-1",), ("wg-1",))

    assert kwargs == {"made": ("id-1",)}
    assert await plugin.remove_vpn_config("aa:bb", "t1", **kwargs) == (None, ("id-1",))


def test_the_undo_names_the_service_only_through_the_signature_check() -> None:
    source = inspect.getsource(vpn_orchestration)
    assert "vpn_type=pushed_vpn_type(config),\n" not in source
    assert "vpn_type=pushed_vpn_type(config)" not in source  # named once, as ``service``
    assert "*_removal_service(adapter, service)," in source
    assert "**_removal_made(adapter, _pushed_ids(_result), vpn_type=service)," in source


def test_the_service_goes_by_position_only_to_a_positional_only_vpn_type() -> None:
    assert _removal_service(PositionalOnly(), "wireguard") == ("wireguard",)
    assert _removal_service(PositionalOnly(), None) == ()
    assert _removal_service(Current(), "wireguard") == ()  # it goes by keyword
    assert _removal_service(OldPlugin(), "wireguard") == ()
    assert _removal_service(PositionalOnlyWireGuard(), "wireguard") == ()
