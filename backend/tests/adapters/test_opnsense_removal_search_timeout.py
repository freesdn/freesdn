# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A search that times out before a tunnel removal deleted anything is no unknown outcome.

An OPNsense tunnel removal reads its saved searches (the WireGuard servers and peers,
the OpenVPN instances) and deletes what is the side's. A search's read timeout was
taken as a write whose answer was lost, so a removal that had deleted nothing yet was
reported as an unknown outcome (``reconciliation_required``) instead of a failure the
operator can simply retry (gate 10, tracked Medium). A search sends no write; a delete
whose answer was lost still leaves the removal unknown.
"""

from __future__ import annotations

import httpx

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.exceptions import AdapterTimeoutError
from tests.adapters.test_opnsense_vpn_tunnel_mark import TAG, TUNNEL, _adapter


def _timed_out() -> AdapterTimeoutError:
    try:
        raise httpx.ReadTimeout("read timed out")
    except httpx.ReadTimeout as exc:
        try:
            raise AdapterTimeoutError("OPNsense request timed out", adapter_id="opnsense") from exc
        except AdapterTimeoutError as wrapped:
            return wrapped


async def test_a_wireguard_search_timing_out_before_any_delete_is_a_failure() -> None:
    adapter, api = _adapter()
    api.get_wireguard_servers.side_effect = _timed_out()

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success is False
    assert result.error_code == "VPN_REMOVE_SEARCH_FAILED"
    assert "WireGuard server search" in result.error


async def test_an_openvpn_search_timing_out_before_any_delete_is_a_failure() -> None:
    adapter, api = _adapter()
    api.get_openvpn_instances.side_effect = _timed_out()

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success is False
    assert result.error_code == "VPN_REMOVE_SEARCH_FAILED"
    api.delete_openvpn_instance.assert_not_awaited()


async def test_a_delete_whose_answer_was_lost_is_still_unknown() -> None:
    adapter, api = _adapter(
        instances=[{"uuid": "o-1", "description": f"tunnel [FreeSDN {TAG}]"}],
    )
    api.delete_openvpn_instance.side_effect = _timed_out()

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, made=("o-1",))

    assert result.success is False
    assert result.error_code == OUTCOME_UNKNOWN


async def test_a_search_timing_out_after_a_delete_is_unknown() -> None:
    adapter, api = _adapter(
        servers=[{"uuid": "s-1", "name": f"s2s-{TAG}"}],
        peers=[{"uuid": "p-1", "name": f"s2s-{TAG}"}],
    )
    api.get_openvpn_instances.side_effect = _timed_out()

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success is False
    assert result.error_code == OUTCOME_UNKNOWN
    assert result.data["removed"] == ["wg_server:s-1", "wg_peer:p-1"]
