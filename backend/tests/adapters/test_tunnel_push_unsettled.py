# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A tunnel side that may be on the device is not a refusal.

The OPNsense, pfSense and RouterOS pushes caught every error and answered a plain
failure, so a change group took a half-made side, or one whose answer was lost, for
a refused one and undid the other gateway's side although this one could be up
(release gate 10,). Such a failure now carries ``OUTCOME_UNKNOWN``, which
the staging chokepoint records as reconciliation_required and never undoes against.
A refusal that left nothing behind keeps its old code.
"""

from __future__ import annotations

import base64
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.exceptions import AdapterRefusedError
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter, _tunnel_tag
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.adapters.wireguard_link import UNSETTLED_SIDE, side_name

TUNNEL = "5d2c0c55-e7e0-4c5a-9b1d-2a7e0c55e7e3"
PEER_KEY = base64.b64encode(bytes([3]) * 32).decode()


def _side() -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    raw = X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return {
        "vpn_type": "wireguard",
        "tunnel_id": TUNNEL,
        "private_key": base64.b64encode(raw).decode(),
        "listen_port": 51822,
        "peer_public_key": PEER_KEY,
        "peer_endpoint": "198.51.100.11:51820",
        "allowed_ips": ["10.251.1.0/24"],
        "persistent_keepalive": 25,
    }


def _listed(*rows: dict[str, Any]) -> dict[str, Any]:
    return {"rows": list(rows), "total": len(rows), "current": 1, "rowCount": -1}


def _opnsense(**api: Any) -> OPNsenseAdapter:
    """An OPNsense without the side, and with a peer an earlier push left of it."""
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    fake = MagicMock()
    fake.refuse_wireguard_off = AsyncMock()
    fake.get_wireguard_servers = AsyncMock(return_value=_listed())
    fake.get_wireguard_peers = AsyncMock(
        return_value=_listed({"uuid": "old", "name": side_name(TUNNEL)})
    )
    fake.add_wireguard_server = AsyncMock(return_value={"uuid": "server-1"})
    fake.add_wireguard_peer = AsyncMock(return_value={"uuid": "peer-1"})
    fake.delete_wireguard_server = AsyncMock()
    fake.apply_wireguard_changes = AsyncMock()
    for name, value in api.items():
        setattr(fake, name, value)
    adapter._api = fake  # type: ignore[assignment]
    adapter._remove_wireguard_link = AsyncMock()  # type: ignore[method-assign]
    return adapter


def _pfsense(**api: Any) -> PfSenseAdapter:
    """As :func:`_opnsense`, for pfSense."""
    adapter = PfSenseAdapter(host="192.0.2.1", username="key", password="secret")
    fake = MagicMock()
    fake.get_wireguard_settings = AsyncMock(return_value={"enable": True})
    fake.get_wireguard_tunnels = AsyncMock(return_value=[])
    fake.get_wireguard_peers = AsyncMock(return_value=[{"id": 0, "descr": side_name(TUNNEL)}])
    fake.add_wireguard_tunnel = AsyncMock(return_value={"name": "tun_wg0"})
    fake.add_wireguard_peer = AsyncMock()
    fake.apply_wireguard_changes = AsyncMock()
    for name, value in api.items():
        setattr(fake, name, value)
    adapter._api = fake  # type: ignore[assignment]
    adapter._remove_wireguard_side = AsyncMock()  # type: ignore[method-assign]
    adapter._remove_made_side = AsyncMock()  # type: ignore[method-assign]
    return adapter


def _mikrotik(**api: Any) -> MikroTikAdapter:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    fake = MagicMock()
    fake.get = AsyncMock(return_value=[])
    fake.add_wireguard_interface = AsyncMock(return_value={".id": "*21"})
    fake.add_wireguard_peer = AsyncMock(return_value={".id": "*22"})
    for name, value in api.items():
        setattr(fake, name, value)
    adapter._api = fake  # type: ignore[assignment]
    adapter._remove_wireguard_side = AsyncMock()  # type: ignore[method-assign]
    adapter._remove_made_side = AsyncMock()  # type: ignore[method-assign]
    return adapter


def _lost() -> httpx.ReadTimeout:
    return httpx.ReadTimeout("no answer")


async def _push(adapter: Any) -> Any:
    if isinstance(adapter, OPNsenseAdapter):
        return await adapter._push_wireguard_link(_side())
    return await adapter.push_vpn_config("aa:bb", _side())


@pytest.mark.parametrize(
    "adapter",
    [
        pytest.param(
            lambda: _opnsense(apply_wireguard_changes=AsyncMock(side_effect=_lost())),
            id="opnsense apply lost",
        ),
        pytest.param(
            lambda: _opnsense(apply_wireguard_changes=AsyncMock(side_effect=RuntimeError("500"))),
            id="opnsense made, apply refused",
        ),
        pytest.param(
            lambda: _opnsense(add_wireguard_peer=AsyncMock(side_effect=_lost())),
            id="opnsense peer lost",
        ),
        pytest.param(
            lambda: _opnsense(
                add_wireguard_peer=AsyncMock(side_effect=AdapterRefusedError("refused")),
                delete_wireguard_server=AsyncMock(side_effect=RuntimeError("busy")),
            ),
            id="opnsense peer refused, server left",
        ),
        pytest.param(
            lambda: _pfsense(apply_wireguard_changes=AsyncMock(side_effect=_lost())),
            id="pfsense apply lost",
        ),
        pytest.param(
            lambda: _pfsense(apply_wireguard_changes=AsyncMock(side_effect=RuntimeError("500"))),
            id="pfsense made, apply refused",
        ),
        pytest.param(
            lambda: _mikrotik(add_wireguard_peer=AsyncMock(side_effect=_lost())),
            id="routeros peer lost",
        ),
        pytest.param(
            lambda: _mikrotik(add_wireguard_interface=AsyncMock(side_effect=_lost())),
            id="routeros interface lost",
        ),
    ],
)
async def test_a_side_that_may_be_on_the_device_is_unsettled(adapter: Any) -> None:
    result = await _push(adapter())

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)


async def test_a_routeros_side_left_half_made_is_unsettled() -> None:
    adapter = _mikrotik(add_wireguard_peer=AsyncMock(side_effect=AdapterRefusedError("refused")))
    adapter._remove_made_side = AsyncMock(  # type: ignore[method-assign]
        side_effect=RuntimeError("busy")
    )
    result = await _push(adapter)
    assert result.error_code == OUTCOME_UNKNOWN


@pytest.mark.parametrize(
    "adapter",
    [
        pytest.param(
            lambda: _opnsense(
                add_wireguard_peer=AsyncMock(side_effect=AdapterRefusedError("refused"))
            ),
            id="opnsense",
        ),
        pytest.param(
            lambda: _pfsense(
                add_wireguard_peer=AsyncMock(side_effect=AdapterRefusedError("refused"))
            ),
            id="pfsense",
        ),
        pytest.param(
            lambda: _mikrotik(
                add_wireguard_peer=AsyncMock(side_effect=AdapterRefusedError("refused"))
            ),
            id="routeros",
        ),
    ],
)
async def test_a_refused_peer_whose_side_was_removed_is_a_plain_refusal(adapter: Any) -> None:
    result = await _push(adapter())

    assert not result.success
    assert result.error_code != OUTCOME_UNKNOWN
    assert UNSETTLED_SIDE not in result.error


# ── removals (the undo of a pushed side) and the template pushes ────


def _refused() -> RuntimeError:
    return AdapterRefusedError("refused")


def _routeros_with_side(**api: Any) -> MikroTikAdapter:
    """A router holding one side: a peer and its interface, as RouterOS lists them."""
    from app.adapters.wireguard_link import side_name

    name = side_name(TUNNEL)
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    fake = MagicMock()
    lists = {
        "/interface/wireguard/peers": [{".id": "*22", "interface": name}],
        "/interface/wireguard": [{".id": "*21", "name": name}],
    }
    fake.get = AsyncMock(side_effect=lambda path: lists[path])
    fake.delete_wireguard_peer = AsyncMock()
    fake.delete_wireguard_interface = AsyncMock()
    fake.add_wireguard_interface = AsyncMock(return_value={".id": "*31"})
    fake.add_wireguard_peer = AsyncMock(return_value={".id": "*32"})
    for key, value in api.items():
        setattr(fake, key, value)
    adapter._api = fake  # type: ignore[assignment]
    return adapter


def _pfsense_with_side(**api: Any) -> PfSenseAdapter:
    from app.adapters.wireguard_link import side_name

    name = side_name(TUNNEL)
    adapter = PfSenseAdapter(host="192.0.2.1", username="key", password="secret")
    fake = MagicMock()
    fake.get_wireguard_settings = AsyncMock(return_value={"enable": True})
    fake.wireguard_package_installed = AsyncMock(return_value=True)
    fake.get_wireguard_peers = AsyncMock(side_effect=[[{"id": 0, "descr": name}], []])
    fake.get_wireguard_tunnels = AsyncMock(side_effect=[[{"id": 0, "descr": name}], []])
    fake.delete_wireguard_peer = AsyncMock()
    fake.delete_wireguard_tunnel = AsyncMock()
    fake.apply_wireguard_changes = AsyncMock()
    fake.get_wireguard_tunnel_status = AsyncMock(return_value=[])
    fake.get_wireguard_peer_status = AsyncMock(return_value=[])
    for key, value in api.items():
        setattr(fake, key, value)
    adapter._api = fake  # type: ignore[assignment]
    return adapter


def _opnsense_with_side(**api: Any) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    fake = MagicMock()
    fake.get_wireguard_servers = AsyncMock(
        return_value={
            "rows": [{"uuid": TUNNEL, "name": f"s-{_tunnel_tag(TUNNEL)}"}],
            "total": 1,
            "current": 1,
            "rowCount": -1,
        }
    )
    fake.get_wireguard_peers = AsyncMock(
        return_value={
            "rows": [{"uuid": TUNNEL, "name": f"p-{_tunnel_tag(TUNNEL)}"}],
            "total": 1,
            "current": 1,
            "rowCount": -1,
        }
    )
    fake.get_openvpn_instances = AsyncMock(
        return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
    )
    fake.delete_wireguard_server = AsyncMock()
    fake.delete_wireguard_peer = AsyncMock()
    fake.apply_wireguard_changes = AsyncMock()
    fake.get_wireguard_handshakes = AsyncMock(
        return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
    )
    fake.get_openvpn_sessions = AsyncMock(
        return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
    )
    fake.apply_openvpn_changes = AsyncMock()
    for key, value in api.items():
        setattr(fake, key, value)
    adapter._api = fake  # type: ignore[assignment]
    return adapter


@pytest.mark.parametrize(
    "adapter",
    [
        pytest.param(
            lambda: _routeros_with_side(
                delete_wireguard_interface=AsyncMock(side_effect=_refused())
            ),
            id="routeros peer gone, interface refused",
        ),
        pytest.param(
            lambda: _routeros_with_side(delete_wireguard_peer=AsyncMock(side_effect=_lost())),
            id="routeros delete lost",
        ),
        pytest.param(
            lambda: _pfsense_with_side(delete_wireguard_tunnel=AsyncMock(side_effect=_refused())),
            id="pfsense peer gone, tunnel refused",
        ),
        pytest.param(
            lambda: _pfsense_with_side(apply_wireguard_changes=AsyncMock(side_effect=_refused())),
            id="pfsense removed, apply refused",
        ),
        pytest.param(
            lambda: _opnsense_with_side(delete_wireguard_peer=AsyncMock(side_effect=_refused())),
            id="opnsense server gone, peer refused",
        ),
        pytest.param(
            lambda: _opnsense_with_side(apply_wireguard_changes=AsyncMock(side_effect=_refused())),
            id="opnsense removed, apply refused",
        ),
        pytest.param(
            lambda: _opnsense_with_side(delete_wireguard_server=AsyncMock(side_effect=_lost())),
            id="opnsense delete lost",
        ),
    ],
)
async def test_a_removal_that_may_have_left_part_of_the_side_is_unsettled(adapter: Any) -> None:
    """An undo that answered "removed" here left the other part on the box unseen."""
    result = await adapter().remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith("check it")


@pytest.mark.parametrize(
    ("adapter", "code"),
    [
        pytest.param(
            lambda: _routeros_with_side(delete_wireguard_peer=AsyncMock(side_effect=_refused())),
            "WIREGUARD_REMOVE_FAILED",
            id="routeros",
        ),
        pytest.param(
            lambda: _pfsense_with_side(delete_wireguard_peer=AsyncMock(side_effect=_refused())),
            None,
            id="pfsense",
        ),
        pytest.param(
            lambda: _opnsense_with_side(
                get_wireguard_servers=AsyncMock(side_effect=_refused()),
                get_wireguard_peers=AsyncMock(
                    return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
                ),
            ),
            "VPN_REMOVE_SEARCH_FAILED",
            id="opnsense",
        ),
    ],
)
async def test_a_removal_refused_before_anything_went_is_a_plain_failure(
    adapter: Any, code: str | None
) -> None:
    result = await adapter().remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    assert result.error_code == code


async def test_a_routeros_side_replaced_in_part_is_unsettled() -> None:
    """One peer left of an earlier side without its interface went, another did not: the
    router holds part of it."""
    from app.adapters.wireguard_link import side_name

    left = [{".id": i, "interface": "*21", "comment": side_name(TUNNEL)} for i in ("*22", "*23")]
    adapter = _routeros_with_side(
        get=AsyncMock(side_effect=lambda path: left if path.endswith("/peers") else []),
        delete_wireguard_peer=AsyncMock(side_effect=[None, _refused()]),
    )

    result = await adapter.push_vpn_config("aa:bb", _side())

    assert result.error_code == OUTCOME_UNKNOWN
    assert "part of the side pushed before for this tunnel was removed (wg_peer:*22)" in (
        result.error
    )
    assert "has none now" not in result.error


@pytest.mark.parametrize("box", ["pfsense", "opnsense"])
async def test_a_replaced_side_the_box_did_not_apply_away_is_unsettled(box: str) -> None:
    """The earlier side left the configuration, the new peer was refused and taken
    away again, and the apply that drops the earlier side failed."""
    if box == "pfsense":
        adapter: Any = _pfsense(
            add_wireguard_peer=AsyncMock(side_effect=_refused()),
            apply_wireguard_changes=AsyncMock(side_effect=_refused()),
        )
        adapter._remove_wireguard_side = AsyncMock(
            side_effect=lambda _name, _force, removed: removed.append("wg_peer:old")
        )
    else:
        adapter = _opnsense(
            add_wireguard_peer=AsyncMock(side_effect=_refused()),
            apply_wireguard_changes=AsyncMock(side_effect=_refused()),
        )
        adapter._remove_wireguard_link = AsyncMock(
            side_effect=lambda _name, removed: removed.append("wg_peer:old")
        )

    result = await _push(adapter)

    assert result.error_code == OUTCOME_UNKNOWN
    assert "did not apply that, so it may still be running" in result.error


async def test_a_replaced_side_that_is_gone_keeps_the_plain_refusal() -> None:
    adapter = _pfsense(add_wireguard_peer=AsyncMock(side_effect=_refused()))
    adapter._remove_wireguard_side = AsyncMock(  # type: ignore[method-assign]
        side_effect=lambda _name, _force, removed: removed.append("wg_peer:old")
    )

    result = await _push(adapter)

    assert result.error_code != OUTCOME_UNKNOWN
    assert result.error.endswith("so this pfSense has none now")


def _template(**api: Any) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    fake = MagicMock()
    fake.add_wireguard_server = AsyncMock(return_value={"uuid": "server-1"})
    fake.apply_wireguard_changes = AsyncMock()
    fake.add_openvpn_instance = AsyncMock(return_value={"uuid": "ovpn-1"})
    fake.apply_openvpn_changes = AsyncMock()
    for key, value in api.items():
        setattr(fake, key, value)
    adapter._api = fake  # type: ignore[assignment]
    return adapter


_WG = {"vpn_type": "wireguard", "tunnel_id": TUNNEL, "server": {"name": "site-a"}}
_OVPN = {"vpn_type": "openvpn", "tunnel_id": TUNNEL, "instance": {"description": "site-a"}}


@pytest.mark.parametrize(
    ("api", "config", "code"),
    [
        pytest.param(
            {"add_wireguard_server": AsyncMock(side_effect=_lost())},
            _WG,
            OUTCOME_UNKNOWN,
            id="wg create lost",
        ),
        pytest.param(
            {"apply_wireguard_changes": AsyncMock(side_effect=_refused())},
            _WG,
            OUTCOME_UNKNOWN,
            id="wg made, apply refused",
        ),
        pytest.param(
            {"add_wireguard_server": AsyncMock(side_effect=_refused())},
            _WG,
            "WIREGUARD_PUSH_FAILED",
            id="wg create refused",
        ),
        pytest.param(
            {"add_openvpn_instance": AsyncMock(side_effect=_lost())},
            _OVPN,
            OUTCOME_UNKNOWN,
            id="ovpn create lost",
        ),
        pytest.param(
            {"apply_openvpn_changes": AsyncMock(side_effect=_refused())},
            _OVPN,
            OUTCOME_UNKNOWN,
            id="ovpn made, apply refused",
        ),
        pytest.param(
            {"add_openvpn_instance": AsyncMock(side_effect=_refused())},
            _OVPN,
            "VPN_PUSH_FAILED",
            id="ovpn create refused",
        ),
    ],
)
async def test_a_template_push_that_may_be_on_the_box_is_unsettled(
    api: dict[str, Any], config: dict[str, Any], code: str
) -> None:
    result = await _template(**api).push_vpn_config("aa:bb", dict(config))

    assert not result.success
    assert result.error_code == code


# ── unreadable answers, incomplete searches, partial grouped writes ─


async def test_an_unreadable_answer_to_an_opnsense_write_may_have_landed(monkeypatch) -> None:
    import app.adapters.opnsense.client as opn_client
    from app.adapters.exceptions import AdapterConnectionError
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    client = adapter._api
    client.max_retries = 1
    reached: list[str] = []

    def _login_page(request: httpx.Request) -> httpx.Response:
        reached.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, text="<html>login</html>", headers={"content-type": "text/html"})

    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(_login_page)
    )
    with pytest.raises(AdapterConnectionError) as wrote:
        await client._request("POST", "/api/openvpn/instances/add", data={}, force=True)
    with pytest.raises(AdapterConnectionError) as read:
        await client._request("GET", "/api/openvpn/instances/search")
    with pytest.raises(AdapterConnectionError) as searched:
        await client._request("POST", "/api/openvpn/instances/search", data={})

    assert reached == [
        "POST /api/openvpn/instances/add",
        "GET /api/openvpn/instances/search",
        "POST /api/openvpn/instances/search",
    ]
    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert not outcome_is_unknown(read.value) and "non-JSON" in str(read.value)
    assert not outcome_is_unknown(searched.value)


async def test_an_unreadable_answer_to_a_routeros_write_may_have_landed(monkeypatch) -> None:
    import app.adapters.mikrotik.client as mt_client
    from app.adapters.exceptions import AdapterConnectionError
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )
    answer = MagicMock(status_code=200, text="<html>", headers={"content-type": "text/html"})
    answer.json.side_effect = ValueError("not json")
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(return_value=answer)
    client._client = http

    with pytest.raises(AdapterConnectionError) as wrote:
        await client._request("PUT", "/interface/vlan", data={"name": "v"}, force=True)
    with pytest.raises(AdapterConnectionError) as read:
        await client._request("GET", "/interface/vlan")

    assert outcome_is_unknown(wrote.value)
    assert not outcome_is_unknown(read.value)


@pytest.mark.parametrize(
    "peers",
    [
        pytest.param({}, id="no rows"),
        pytest.param({"rows": [], "total": 1001, "current": 1, "rowCount": -1}, id="truncated"),
        pytest.param(
            {"rows": [], "total": "3", "current": 1, "rowCount": -1}, id="truncated, total as text"
        ),
        pytest.param(
            {"rows": [{"name": "tunnel-x"}], "total": 1, "current": 1, "rowCount": -1},
            id="row without uuid",
        ),
        pytest.param(
            {"rows": ["junk"], "total": 1, "current": 1, "rowCount": -1}, id="row not an object"
        ),
    ],
)
async def test_an_opnsense_removal_believes_only_a_complete_search(peers: Any) -> None:
    """The peer search did not answer every row: not removed, and nothing is deleted,
    the instance included (it was, and WireGuard applied, before both searches were read
    first). Nothing written, the outcome is known."""
    adapter = _opnsense_with_side(get_wireguard_peers=AsyncMock(return_value=peers))

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    assert result.error_code != OUTCOME_UNKNOWN
    assert "search answered" in result.error
    adapter._api.delete_wireguard_server.assert_not_awaited()
    adapter._api.delete_wireguard_peer.assert_not_awaited()
    adapter._api.apply_wireguard_changes.assert_not_awaited()


async def test_a_replaced_side_then_a_lost_answer_does_not_say_none_now() -> None:
    adapter = _pfsense(add_wireguard_tunnel=AsyncMock(side_effect=_lost()))
    adapter._remove_wireguard_side = AsyncMock(  # type: ignore[method-assign]
        side_effect=lambda _name, _force, removed: removed.append("wg_peer:old")
    )

    result = await _push(adapter)

    assert result.error_code == OUTCOME_UNKNOWN
    assert "has none now" not in result.error
    # The new tunnel may be on the box: no apply puts it in effect.
    assert "so it may still be running" in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


async def test_a_pfsense_vlan_made_and_not_assigned_is_unsettled(monkeypatch) -> None:
    adapter = PfSenseAdapter(host="192.0.2.1", username="key", password="secret")
    fake = MagicMock()
    fake.get_vlans = AsyncMock(return_value=[])
    fake.get_interfaces = AsyncMock(return_value=[])
    # No other interface's change waits to be applied.
    fake.pending_interfaces = AsyncMock(return_value=[])
    fake.refuse_name_of_an_alias = AsyncMock()
    fake.add_vlan = AsyncMock(return_value={"vlanif": "igb1.30"})
    fake.assign_interface = AsyncMock(side_effect=_refused())
    adapter._api = fake  # type: ignore[assignment]

    result = await adapter.create_vlan_interface(30, name="cams", parent_if="igb1")

    assert result.error_code == OUTCOME_UNKNOWN
    assert "the VLAN was made on igb1" in result.error


async def test_a_pfsense_write_whose_answer_was_lost_is_unsettled() -> None:
    from app.adapters.pfsense.adapter import _failure

    assert _failure(_lost()).error_code == OUTCOME_UNKNOWN
    assert _failure(_refused()).error_code is None


async def test_a_routeros_vlan_made_without_its_address_is_unsettled() -> None:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    fake = MagicMock()
    fake.get_vlan_interfaces = AsyncMock(return_value=[])
    fake.get = AsyncMock(return_value=[])
    fake.add_vlan_interface = AsyncMock(return_value={"ret": "*5"})
    fake.add_ip_address = AsyncMock(side_effect=_refused())
    adapter._api = fake  # type: ignore[assignment]

    result = await adapter.create_vlan_interface(
        30, name="cams", subnet="10.30.0.0/24", gateway_ip="10.30.0.1", parent_if="ether2"
    )

    assert result.error_code == OUTCOME_UNKNOWN


# ── gate 10 an OPNsense add without an id ─────────────────────────

_ADD_WITHOUT_AN_ID = [
    pytest.param({}, id="empty"),
    pytest.param({"result": "saved"}, id="saved, no id"),
    pytest.param({"result": "saved", "uuid": ""}, id="empty id"),
    pytest.param({"result": "saved", "uuid": " "}, id="blank id"),
    pytest.param({"result": "saved", "uuid": None}, id="null id"),
    pytest.param({"result": "saved", "uuid": 7}, id="id not text"),
]


def _opnsense_answering(monkeypatch: Any, add_answer: Any, sent: list[str]) -> OPNsenseAdapter:
    import app.adapters.opnsense.client as opn_client

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        if request.url.path == "/api/wireguard/general/get":
            return httpx.Response(200, json={"general": {"enabled": "1"}})
        if request.url.path.endswith("/addServer"):
            return httpx.Response(200, json=add_answer)
        if "/del" in request.url.path:
            return httpx.Response(200, json={"result": "deleted"})
        if "reconfigure" in request.url.path:
            return httpx.Response(200, json={"result": "ok"})
        if "/search" in request.url.path:
            return httpx.Response(200, json=_listed())
        return httpx.Response(200, json={"result": "saved", "uuid": "peer-1"})

    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )
    adapter._remove_wireguard_link = AsyncMock()  # type: ignore[method-assign]
    return adapter


@pytest.mark.parametrize("add_answer", _ADD_WITHOUT_AN_ID)
async def test_an_opnsense_add_answered_without_an_id_may_have_landed(
    monkeypatch, add_answer
) -> None:
    """OPNsense answers an add with the new item's id. Without one, the item may be on
    the box and nothing names it: no peer is made on top of an empty server id, no
    apply follows, and the push is unsettled, never configured."""
    from app.services.adapter_staging import outcome_is_unknown

    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, add_answer, sent)

    with pytest.raises(Exception) as made:
        await adapter._api.add_wireguard_server({"name": "wg"}, force=True)
    assert outcome_is_unknown(made.value) and "may have been made" in str(made.value)

    sent.clear()
    result = await _push(adapter)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    assert not any(p.endswith("/addClient") or "reconfigure" in p for p in sent)


@pytest.mark.parametrize("add_answer", _ADD_WITHOUT_AN_ID)
async def test_an_opnsense_peer_add_answered_without_an_id_may_have_landed(
    monkeypatch, add_answer
) -> None:
    import app.adapters.opnsense.client as opn_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/wireguard/general/get":
            return httpx.Response(200, json={"general": {"enabled": "1"}})
        return httpx.Response(200, json=add_answer)

    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(answer)
    )
    with pytest.raises(Exception) as made:
        await client.add_wireguard_peer({"name": "p"}, force=True)
    assert outcome_is_unknown(made.value)


async def test_an_opnsense_add_with_its_id_goes_on(monkeypatch) -> None:
    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, {"result": "saved", "uuid": "server-1"}, sent)

    result = await _push(adapter)

    assert result.success, result.error
    assert result.data["server"] == "server-1"
    assert any(p.endswith("/addClient") for p in sent)


# ── server errors to writes; removal listings ──────────────────────


@pytest.mark.parametrize("status", [500, 502, 504])
async def test_a_server_error_to_an_opnsense_write_may_have_landed(monkeypatch, status) -> None:
    import app.adapters.opnsense.client as opn_client
    from app.adapters.exceptions import AdapterError
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client.max_retries = 1
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(status, text="gateway")),
    )

    with pytest.raises(AdapterError) as wrote:
        await client._request("POST", "/api/wireguard/server/addServer", data={}, force=True)
    with pytest.raises(AdapterError) as read:
        await client._request("GET", "/api/wireguard/server/searchServer")

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert not outcome_is_unknown(read.value)


async def test_a_server_error_to_a_routeros_write_may_have_landed(monkeypatch) -> None:
    import app.adapters.mikrotik.client as mt_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )
    answer = MagicMock(status_code=504, text="gateway timeout", headers={})
    answer.json.side_effect = ValueError("not json")
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(return_value=answer)
    client._client = http

    with pytest.raises(mt_client.MikroTikAPIError) as wrote:
        await client._request("PUT", "/interface/wireguard", data={"name": "w"}, force=True)
    with pytest.raises(mt_client.MikroTikAPIError) as read:
        await client._request("GET", "/interface/wireguard")

    assert outcome_is_unknown(wrote.value)
    assert not outcome_is_unknown(read.value)


@pytest.mark.parametrize(
    "listing",
    [
        pytest.param({}, id="empty body"),
        pytest.param([{"name": "x"}], id="row without its id"),
        pytest.param({"error": "busy"}, id="not a list"),
        pytest.param([{".id": "*1"}], id="row without the field it is matched by"),
        pytest.param([{".id": "*1", "interface": None, "name": None}], id="matched field null"),
        pytest.param([{".id": "*1", "interface": 3, "name": 3}], id="matched field not text"),
        # a blank name, or an id that is not RouterOS's text.
        pytest.param([{".id": "*1", "interface": " ", "name": ""}], id="matched field blank"),
        pytest.param([{".id": 1, "interface": "wg-x", "name": "wg-x"}], id="id not text"),
    ],
)
async def test_a_routeros_removal_believes_only_a_listing_of_rows(listing: Any) -> None:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    fake = MagicMock()
    fake.get = AsyncMock(return_value=listing)
    fake.delete_wireguard_peer = AsyncMock()
    fake.delete_wireguard_interface = AsyncMock()
    adapter._api = fake  # type: ignore[assignment]

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and result.error_code == "WIREGUARD_REMOVE_FAILED"
    fake.delete_wireguard_peer.assert_not_awaited()


@pytest.mark.parametrize(
    "listing",
    [
        pytest.param({}, id="empty body"),
        pytest.param([{"descr": "x"}], id="row without its id"),
        pytest.param(["junk"], id="row not an object"),
    ],
)
async def test_a_pfsense_removal_listing_holds_its_rows(listing: Any) -> None:
    from app.adapters.pfsense.client import PfSenseAPIError, PfSenseClient

    client = PfSenseClient("192.0.2.1", api_key="fixture-key")
    client.get = AsyncMock(return_value=listing)  # type: ignore[method-assign]

    with pytest.raises(PfSenseAPIError, match="without its rows"):
        await client.get_wireguard_peers(strict=True)


async def test_a_pfsense_removal_reads_its_listings_strictly() -> None:
    adapter = _pfsense_with_side()
    await adapter.remove_vpn_config("aa:bb", TUNNEL)

    for read in (adapter._api.get_wireguard_peers, adapter._api.get_wireguard_tunnels):
        assert read.await_args_list and all(
            call.kwargs == {"strict": True} for call in read.await_args_list
        )


# ── ─────────────────────────────────────────────────────────────────


async def test_a_routeros_server_error_numbered_only_is_counted_lost(monkeypatch) -> None:
    """RouterOS can answer a 500 with ``{"error": 500}``: the write may have been made."""
    import app.adapters.mikrotik.client as mt_client
    from app.adapters.apply_context import apply_window, counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )
    answer = MagicMock(status_code=500, text="", headers={})
    answer.json.return_value = {"error": 500}
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(return_value=answer)
    client._client = http

    with apply_window(), counting_device_writes() as ledger:
        with pytest.raises(mt_client.MikroTikAPIError) as wrote:
            await client._request("PUT", "/interface/wireguard", data={"name": "w"}, force=True)

    assert outcome_is_unknown(wrote.value)
    assert (ledger.lost, ledger.refused) == (1, 0)


async def test_a_pfsense_removal_needs_the_names_it_matches_by() -> None:
    adapter = _pfsense_with_side(get_wireguard_peers=AsyncMock(return_value=[{"id": 0}]))

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and result.error_code != OUTCOME_UNKNOWN
    adapter._api.delete_wireguard_peer.assert_not_awaited()


async def test_a_pfsense_removal_that_cannot_clear_its_rows_does_not_say_gone() -> None:
    from app.adapters.wireguard_link import side_name

    always = AsyncMock(return_value=[{"id": 0, "descr": side_name(TUNNEL)}])
    adapter = _pfsense_with_side(get_wireguard_peers=always)

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert adapter._api.delete_wireguard_peer.await_count == 64
    adapter._api.delete_wireguard_tunnel.assert_not_awaited()


@pytest.mark.parametrize("running", [True, False])
async def test_a_pfsense_removal_applies_a_side_still_running(running: bool) -> None:
    """An earlier removal deleted the side, then its apply failed: the listings are
    empty, WireGuard still runs it, and only the apply takes it down."""
    from app.adapters.wireguard_link import side_name

    status = [{"id": 0, "descr": side_name(TUNNEL)}] if running else [{"id": 0, "descr": "x"}]
    adapter = _pfsense_with_side(
        get_wireguard_peers=AsyncMock(return_value=[]),
        get_wireguard_tunnels=AsyncMock(return_value=[]),
        get_wireguard_tunnel_status=AsyncMock(return_value=status),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success
    assert adapter._api.apply_wireguard_changes.await_count == (1 if running else 0)
    for read in (adapter._api.get_wireguard_tunnel_status, adapter._api.get_wireguard_peer_status):
        assert all(call.kwargs == {"strict": True} for call in read.await_args_list)


async def test_a_pfsense_removal_that_cannot_read_what_runs_does_not_say_gone() -> None:
    adapter = _pfsense_with_side(
        get_wireguard_peers=AsyncMock(return_value=[]),
        get_wireguard_tunnels=AsyncMock(return_value=[]),
        get_wireguard_peer_status=AsyncMock(return_value=[{"id": 0}]),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize(
    ("what", "reads", "running", "applied"),
    [
        pytest.param("wireguard", "get_wireguard_handshakes", True, True, id="wg running"),
        pytest.param("wireguard", "get_wireguard_handshakes", False, False, id="wg gone"),
        pytest.param("wireguard", "get_wireguard_handshakes", None, False, id="wg unreadable"),
        pytest.param("openvpn", "get_openvpn_sessions", True, True, id="ovpn running"),
        pytest.param("openvpn", "get_openvpn_sessions", False, False, id="ovpn gone"),
    ],
)
async def test_an_opnsense_removal_applies_a_side_still_running(
    what: str, reads: str, running: bool | None, applied: bool
) -> None:
    from app.adapters.opnsense.adapter import _tunnel_tag

    if what == "wireguard":
        row = {"type": "interface", "ifname": f"fsdn-{_tunnel_tag(TUNNEL)}" if running else "wg0"}
    else:
        # The side's instance by the id its push made, another's otherwise.
        mark = f"office [FreeSDN tunnel {TUNNEL}]"
        row = {"type": "server", "id": "u1" if running else "u2"}
        row["description"] = mark if running else "other"
    answer = (
        "text dump"
        if running is None
        else {"rows": [row], "total": 1, "current": 1, "rowCount": -1}
    )
    adapter = _opnsense_with_side(
        get_wireguard_servers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_peers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_openvpn_instances=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        **{reads: AsyncMock(return_value=answer)},
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, made=("u1",))

    # Gate 10 a caller without a change ledger is told the running state
    # cannot tell, and nothing is applied.
    assert result.success is (running is not None)
    apply = (
        adapter._api.apply_wireguard_changes
        if what == "wireguard"
        else adapter._api.apply_openvpn_changes
    )
    assert apply.await_count == (1 if applied else 0)


async def test_an_opnsense_removal_that_cannot_read_what_runs_does_not_say_gone() -> None:
    adapter = _opnsense_with_side(
        get_wireguard_servers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_peers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_openvpn_instances=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_handshakes=AsyncMock(side_effect=_refused()),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize("unreadable", ["over the size cap", "undecodable"])
async def test_an_opnsense_write_answered_unreadably_may_have_landed(
    monkeypatch, unreadable
) -> None:
    import app.adapters.opnsense.client as opn_client
    from app.adapters.exceptions import AdapterError
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client.max_retries = 1

    def answer(_request: httpx.Request) -> httpx.Response:
        if unreadable == "over the size cap":
            return httpx.Response(200, headers={"Content-Length": str(10**10)}, content=b"{}")
        return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=b"not gzip")

    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(answer)
    )

    with pytest.raises(Exception) as wrote:
        await client._request("POST", "/api/wireguard/server/addServer", data={}, force=True)

    assert outcome_is_unknown(wrote.value), repr(wrote.value)
    assert isinstance(wrote.value, (AdapterError, httpx.HTTPError, Exception))


# ── ─────────────────────────────────────────────────────────────────


async def test_a_pfsense_removal_reads_the_listings_only_where_wireguard_is() -> None:
    adapter = _pfsense_with_side(
        get_wireguard_settings=AsyncMock(return_value=None),
        wireguard_package_installed=AsyncMock(return_value=False),
    )

    assert await adapter.side_renamed(TUNNEL) is None  # asked before a removal (E1102)
    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success
    adapter._api.get_wireguard_peers.assert_not_awaited()
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize("status", [404, 424])
async def test_a_strict_pfsense_listing_keeps_an_unavailable_answer(status) -> None:
    from app.adapters.pfsense.client import PfSenseAPIError, PfSenseClient

    client = PfSenseClient("192.0.2.1", api_key="fixture-key")
    client.get = AsyncMock(  # type: ignore[method-assign]
        side_effect=PfSenseAPIError("not installed", status_code=status)
    )

    assert await client.get_wireguard_peers() == []
    with pytest.raises(PfSenseAPIError):
        await client.get_wireguard_peers(strict=True)
    with pytest.raises(PfSenseAPIError):
        await client.get_wireguard_tunnel_status(strict=True)


async def test_a_pfsense_removal_that_clears_its_rows_on_the_last_delete_is_done() -> None:
    from app.adapters.wireguard_link import side_name

    row = [{"id": 0, "descr": side_name(TUNNEL)}]
    adapter = _pfsense_with_side(get_wireguard_peers=AsyncMock(side_effect=[row] * 64 + [[]]))

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success
    assert adapter._api.delete_wireguard_peer.await_count == 64


@pytest.mark.parametrize(
    ("answer", "ours"),
    [
        pytest.param(
            {
                "rows": [{"type": "interface", "if": "wg0", "ifname": "s2s-fsdn5d2c0c55e7e0"}],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            },
            True,
            id="running, named in ifname",
        ),
        pytest.param(
            {"rows": [], "total": 1, "current": 1, "rowCount": -1},
            None,
            id="fewer rows than its total",
        ),
        pytest.param(
            {"rows": [{"type": "peer", "if": "wg0"}], "total": 1, "current": 1, "rowCount": -1},
            None,
            id="row without a name",
        ),
        pytest.param(
            {"rows": ["wg0"], "total": 1, "current": 1, "rowCount": -1},
            None,
            id="row not an object",
        ),
        pytest.param(
            {
                "rows": [{"type": "interface", "ifname": "other"}],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            },
            False,
            id="gone",
        ),
    ],
)
async def test_an_opnsense_removal_reads_what_runs_completely(answer, ours) -> None:
    """Gate 10 an answer that cannot tell (``ours`` None) is an error of the
    removal, and nothing is applied."""
    adapter = _opnsense_with_side(
        get_wireguard_servers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_peers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_openvpn_instances=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_handshakes=AsyncMock(return_value=answer),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success is (ours is not None)
    assert adapter._api.apply_wireguard_changes.await_count == (1 if ours else 0)


@pytest.mark.parametrize(
    "search",
    ["get_wireguard_servers", "get_wireguard_peers", "get_openvpn_instances"],
)
async def test_an_opnsense_removal_needs_the_names_it_matches_by(search) -> None:
    adapter = _opnsense_with_side(
        **{
            search: AsyncMock(
                return_value={"rows": [{"uuid": "u1"}], "total": 1, "current": 1, "rowCount": -1}
            )
        }
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success


@pytest.mark.parametrize(
    ("service", "answer", "confirmed"),
    [
        ("wireguard", {"result": "ok"}, True),
        ("wireguard", {"status": "failed"}, False),
        ("wireguard", {}, False),
        ("openvpn", {"result": "ok"}, True),
        ("openvpn", {"status": "ok"}, True),
        ("openvpn", {"status": "failed"}, False),
    ],
)
async def test_an_opnsense_apply_is_confirmed_by_its_answer(
    monkeypatch, service, answer, confirmed
) -> None:
    import app.adapters.opnsense.client as opn_client

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=answer)),
    )
    apply = getattr(client, f"apply_{service}_changes")

    if confirmed:
        assert await apply(force=True) == answer
    else:
        # {"status": "failed"} is refused in the request (gate 10 piece 7), the rest
        # by the apply's own check.
        with pytest.raises(
            opn_client.OPNsenseAPIError, match="did not confirm|rejected the request"
        ):
            await apply(force=True)


async def test_an_opnsense_removal_whose_apply_is_not_confirmed_is_not_gone() -> None:
    from app.adapters.opnsense.client import OPNsenseAPIError

    adapter = _opnsense_with_side(
        apply_wireguard_changes=AsyncMock(side_effect=OPNsenseAPIError("did not confirm"))
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and result.error_code == OUTCOME_UNKNOWN


# ── ─────────────────────────────────────────────────────────────────


async def test_a_pfsense_settings_route_missing_is_not_wireguard_absent() -> None:
    """A 404 from the settings route of a build that does not register it, while
    the package is installed: the removal reads the listings, it does not skip."""
    adapter = _pfsense_with_side(get_wireguard_settings=AsyncMock(return_value=None))

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    adapter._api.wireguard_package_installed.assert_awaited_once()
    adapter._api.get_wireguard_peers.assert_awaited()
    assert result.success
    adapter._api.apply_wireguard_changes.assert_awaited_once()


@pytest.mark.parametrize(
    ("rows", "installed"),
    [
        pytest.param(
            [
                {"id": 0, "name": "pfSense-pkg-Tailscale", "shortname": "Tailscale"},
                {"id": 1, "name": "pfSense-pkg-WireGuard", "shortname": "WireGuard"},
            ],
            True,
            id="the lab's two packages",
        ),
        pytest.param(
            [{"id": 0, "name": "pfSense-pkg-Tailscale", "shortname": "Tailscale"}],
            False,
            id="no WireGuard",
        ),
    ],
)
async def test_the_pfsense_package_list_says_whether_wireguard_is_installed(
    rows, installed
) -> None:
    from app.adapters.pfsense.client import PfSenseClient

    client = PfSenseClient("192.0.2.1", api_key="fixture-key")
    client.get = AsyncMock(return_value=rows)  # type: ignore[method-assign]

    assert await client.wireguard_package_installed() is installed
    client.get.assert_awaited_once_with("/system/packages", params=None)


@pytest.mark.parametrize(
    "answer",
    [
        {},
        None,
        [{"name": "pfSense-pkg-WireGuard"}],
        [{"id": 0}],
        [{"id": 0, "name": None, "shortname": None}],
        [{"id": 0, "name": "pfSense-pkg-Cron"}, {"id": 1, "name": 7}],
        [{"id": 0, "name": "  "}],
    ],
    ids=[
        "empty",
        "null",
        "row without its id",
        "row without a name",
        "null names",
        "a name not text",
        "a blank name",
    ],
)
async def test_a_pfsense_package_list_it_cannot_read_is_no_answer(answer) -> None:
    from app.adapters.pfsense.client import PfSenseAPIError, PfSenseClient

    client = PfSenseClient("192.0.2.1", api_key="fixture-key")
    client.get = AsyncMock(return_value=answer)  # type: ignore[method-assign]

    with pytest.raises(PfSenseAPIError):
        await client.wireguard_package_installed()


@pytest.mark.parametrize(
    "answer",
    [{}, {"status": "failed"}, {"result": "saved"}, None],
    ids=["empty", "status failed", "saved", "null"],
)
@pytest.mark.parametrize(
    "delete",
    ["delete_wireguard_server", "delete_wireguard_peer", "delete_openvpn_instance"],
)
async def test_an_opnsense_delete_not_answered_deleted_is_unknown(answer, delete) -> None:
    from app.adapters.opnsense.client import OPNsenseClient
    from app.services.adapter_staging import outcome_is_unknown

    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client.post = AsyncMock(return_value=answer)  # type: ignore[method-assign]

    with pytest.raises(Exception, match="did not confirm deleting") as raised:
        await getattr(client, delete)("u1", force=True)

    assert outcome_is_unknown(raised.value)
    client.post = AsyncMock(return_value={"result": "deleted"})  # type: ignore[method-assign]
    assert await getattr(client, delete)("u1", force=True) == {"result": "deleted"}


async def test_an_opnsense_removal_whose_delete_is_unconfirmed_is_not_done() -> None:
    from app.adapters.opnsense.client import OPNsenseUnsettledWriteError

    adapter = _opnsense_with_side(
        delete_wireguard_server=AsyncMock(
            side_effect=OPNsenseUnsettledWriteError("OPNsense did not confirm deleting")
        )
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success


@pytest.mark.parametrize(
    ("saved", "running", "made", "ours"),
    [
        pytest.param(
            [], [{"id": "u-gone", "description": ""}], (), None, id="id only: may be ours"
        ),
        pytest.param(
            [{"uuid": "u-theirs", "description": "theirs"}],
            [{"id": "u-theirs", "description": ""}],
            (),
            False,
            id="id of a saved instance not ours",
        ),
        # the mark is text anyone can write.
        pytest.param(
            [],
            [{"id": "u-1", "description": f"office [FreeSDN tunnel {TUNNEL}]"}],
            (),
            None,
            id="the push's mark alone: cannot tell",
        ),
        pytest.param(
            [],
            [{"id": "u-1", "description": f"office [FreeSDN tunnel {TUNNEL}]"}],
            ("u-1",),
            True,
            id="ours by the id the push made",
        ),
        pytest.param(
            [],
            [{"id": "u-1", "description": f"tunnel {TUNNEL}"}],
            (),
            False,
            id="the tunnel id without the mark",
        ),
        pytest.param([], [{"id": "u-1", "description": "theirs"}], (), False, id="theirs"),
    ],
)
async def test_an_opnsense_openvpn_instance_running_is_told_apart(
    saved, running, made, ours
) -> None:
    adapter = _opnsense_with_side(
        get_openvpn_instances=AsyncMock(
            return_value={"rows": saved, "total": len(saved), "current": 1, "rowCount": -1}
        ),
        get_openvpn_sessions=AsyncMock(
            return_value={"rows": running, "total": len(running), "current": 1, "rowCount": -1}
        ),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, made=made)

    assert result.success is (ours is not None)
    assert adapter._api.apply_openvpn_changes.await_count == (1 if ours else 0)


@pytest.mark.parametrize(
    "rows",
    [
        [{"uuid": "u1", "name": None}],
        [{"uuid": "u1", "name": 7}],
        [{"uuid": " u1 ", "name": "s"}],
        [{"uuid": 7, "name": "s"}],
        [{"uuid": "  ", "name": "s"}],
    ],
    ids=[
        "null name",
        "a name that is not text",
        "an id with spaces around it",
        "an id that is not text",
        "a blank id",
    ],
)
@pytest.mark.parametrize("listing", ["get_wireguard_servers", "get_wireguard_peers"])
async def test_an_opnsense_saved_row_without_a_name_is_an_incomplete_search(rows, listing) -> None:
    """Either WireGuard search incomplete: neither kind is deleted and WireGuard is not
    applied (the side's peer was deleted and WireGuard applied
    after the server search was incomplete)."""
    adapter = _opnsense_with_side(
        **{
            listing: AsyncMock(
                return_value={"rows": rows, "total": len(rows), "current": 1, "rowCount": -1}
            )
        }
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    adapter._api.delete_wireguard_server.assert_not_awaited()
    adapter._api.delete_wireguard_peer.assert_not_awaited()
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize(
    "row",
    [{"name": "", "ifname": ""}, {"name": None, "ifname": None}, {"ifname": 3}],
    ids=["empty", "null", "not text"],
)
async def test_an_opnsense_wireguard_instance_running_unnamed_is_not_applied(row) -> None:
    """It may be the side (an earlier removal deleted it and did not apply that) or
    someone else's: the removal says it cannot tell, and applies nothing."""
    adapter = _opnsense_with_side(
        get_wireguard_servers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_peers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_handshakes=AsyncMock(
            return_value={"rows": [row], "total": 1, "current": 1, "rowCount": -1}
        ),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and "Check the gateway" in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


# ── ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "api",
    [
        pytest.param(
            {"get_wireguard_peers": AsyncMock(return_value=[{"id": 0, "descr": None}])},
            id="saved peer, name null",
        ),
        pytest.param(
            {
                "get_wireguard_peers": AsyncMock(return_value=[]),
                "get_wireguard_tunnels": AsyncMock(return_value=[{"id": 0, "descr": 5}]),
            },
            id="saved tunnel, name not text",
        ),
        pytest.param(
            {
                "get_wireguard_peers": AsyncMock(return_value=[]),
                "get_wireguard_tunnels": AsyncMock(return_value=[]),
                "get_wireguard_tunnel_status": AsyncMock(return_value=[{"id": 0, "descr": None}]),
            },
            id="running tunnel, name null",
        ),
    ],
)
async def test_a_pfsense_removal_needs_names_that_are_text(api: dict[str, Any]) -> None:
    """A row whose name is not text may be the side's: the removal does not take
    it for someone else's and report the side gone."""
    adapter = _pfsense_with_side(**api)

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success


@pytest.mark.parametrize("descr", ["", "   "], ids=["empty", "blank"])
@pytest.mark.parametrize("kind", ["tunnel", "peer"])
async def test_a_pfsense_side_running_unnamed_is_not_applied(kind: str, descr: str) -> None:
    """Nothing of the side is saved any more; a running row has no name, so it may be
    the side (an earlier removal's apply failed) or someone else's: the removal says it
    cannot tell, and applies nothing (gate 10)."""
    running = [{"id": 0, "descr": descr}]
    adapter = _pfsense_with_side(
        get_wireguard_peers=AsyncMock(return_value=[]),
        get_wireguard_tunnels=AsyncMock(return_value=[]),
        get_wireguard_tunnel_status=AsyncMock(return_value=running if kind == "tunnel" else []),
        get_wireguard_peer_status=AsyncMock(return_value=running if kind == "peer" else []),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and result.error_code == "VPN_RUNNING_STATE_UNCLEAR"
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize("box", ["pfsense", "opnsense"])
@pytest.mark.parametrize("failure", [_lost, _refused], ids=["answer lost", "refused"])
async def test_the_apply_of_a_replacing_side_is_sent_once(box: str, failure: Any) -> None:
    """The earlier side was removed and the new one made; the apply that takes both in
    effect did not come back done. It may have been made: cleanup does not send it a
    second time, and says the removed side may still be running."""
    apply = AsyncMock(side_effect=failure())
    if box == "pfsense":
        adapter: Any = _pfsense(apply_wireguard_changes=apply)
        adapter._remove_wireguard_side = AsyncMock(
            side_effect=lambda _name, _force, removed: removed.append("wg_peer:old")
        )
    else:
        adapter = _opnsense(apply_wireguard_changes=apply)
        adapter._remove_wireguard_link = AsyncMock(
            side_effect=lambda _name, removed: removed.append("wg_peer:old")
        )

    result = await _push(adapter)

    assert apply.await_count == 1
    assert result.error_code == OUTCOME_UNKNOWN
    assert "did not apply that, so it may still be running" in result.error


# Release gate 10, the other adds that make a tunnel.


@pytest.mark.parametrize("add_answer", _ADD_WITHOUT_AN_ID)
async def test_an_opnsense_openvpn_add_answered_without_an_id_may_have_landed(
    monkeypatch, add_answer
) -> None:
    """An OpenVPN instance add answered without an id may be on the box: the push is
    unsettled and nothing is applied, never "configured"."""
    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, add_answer, sent)
    real = adapter._api._client._transport.handle_async_request

    async def openvpn(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/openvpn/instances/add":
            sent.append(request.url.path)
            return httpx.Response(200, json=add_answer)
        return await real(request)

    adapter._api._client._transport.handle_async_request = openvpn  # type: ignore[method-assign]

    result = await adapter.push_vpn_config(
        "aa:bb", {"vpn_type": "openvpn", "tunnel_id": TUNNEL, "instance": {"role": "server"}}
    )

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert sent == ["/api/openvpn/instances/add"], "nothing is applied on top of it"


@pytest.mark.parametrize(
    "lost",
    [
        pytest.param(_lost, id="answer lost"),
        pytest.param(lambda: None, id="saved without an id"),
    ],
)
async def test_an_opnsense_template_push_stops_at_an_unknown_server(monkeypatch, lost) -> None:
    """A template push (server and peer sections) whose server add may have landed
    makes no peer on top of it and applies nothing."""
    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, {"result": "saved"}, sent)
    if lost() is not None:
        adapter._api.add_wireguard_server = AsyncMock(side_effect=lost())  # type: ignore[method-assign]

    result = await adapter.push_vpn_config(
        "aa:bb",
        {
            "vpn_type": "wireguard",
            "tunnel_id": TUNNEL,
            "server": {"name": "wg", "port": "51820"},
            "peer": {"name": "far", "pubkey": "x"},
        },
    )

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    assert not any(p.endswith("/addClient") or "reconfigure" in p for p in sent)


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param({}, id="empty"),
        pytest.param({"name": ""}, id="empty name"),
        pytest.param({"name": "  "}, id="blank name"),
        pytest.param({"name": None}, id="null name"),
        pytest.param({"name": 7}, id="a number"),
        pytest.param({"name": True}, id="a flag"),
        pytest.param({"name": ["tun_wg0"]}, id="a list"),
        pytest.param([], id="not an object"),
    ],
)
async def test_a_pfsense_tunnel_add_that_names_no_tunnel_may_have_landed(answer) -> None:
    """pfSense said it saved the tunnel but not under which name: it may be on the
    box, no peer is made with an empty tunnel name and nothing is applied."""
    adapter = _pfsense(add_wireguard_tunnel=AsyncMock(return_value=answer))

    result = await _push(adapter)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    adapter._api.add_wireguard_peer.assert_not_awaited()
    adapter._api.apply_wireguard_changes.assert_not_awaited()


# ── gate 10 a replacement whose new side may be on the box ────────


def _replacing(box: str, **api: Any) -> Any:
    """A push that first removed the side pushed before for this tunnel."""
    if box == "pfsense":
        adapter: Any = _pfsense(**api)
        adapter._remove_wireguard_side = AsyncMock(
            side_effect=lambda _name, _force, removed: removed.append("wg_peer:old")
        )
    else:
        adapter = _opnsense(**api)
        adapter._remove_wireguard_link = AsyncMock(
            side_effect=lambda _name, removed: removed.append("wg_peer:old")
        )
    return adapter


@pytest.mark.parametrize(
    ("box", "api"),
    [
        pytest.param(
            "pfsense", {"add_wireguard_tunnel": AsyncMock(side_effect=_lost())}, id="pf lost add"
        ),
        pytest.param(
            "pfsense",
            {"add_wireguard_tunnel": AsyncMock(return_value={"name": ""})},
            id="pf add names nothing",
        ),
        pytest.param(
            "pfsense",
            {"add_wireguard_tunnel": AsyncMock(return_value={"name": 7})},
            id="pf add names a number",
        ),
        pytest.param(
            "pfsense", {"add_wireguard_peer": AsyncMock(side_effect=_lost())}, id="pf lost peer"
        ),
        pytest.param(
            "opnsense",
            {"add_wireguard_server": AsyncMock(side_effect=_lost())},
            id="opn lost server add",
        ),
        pytest.param(
            "opnsense",
            {"add_wireguard_peer": AsyncMock(side_effect=_lost())},
            id="opn lost peer add",
        ),
    ],
)
async def test_a_replacement_that_may_be_on_the_box_is_not_applied(box: str, api: Any) -> None:
    """The side pushed before was removed, and the new one may now be on the box in
    part: the apply that drops the old side would put that part in effect, so nothing
    more is sent, and the answer says the old side may still be running."""
    adapter = _replacing(box, **api)

    result = await _push(adapter)

    assert result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    assert "so it may still be running" in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize("box", ["pfsense", "opnsense"])
async def test_a_refused_replacement_still_applies_the_old_side_away(box: str) -> None:
    """A clean refusal of the new side leaves nothing of it on the box: the apply that
    drops the old side is still sent."""
    if box == "pfsense":
        adapter = _replacing(box, add_wireguard_tunnel=AsyncMock(side_effect=_refused()))
    else:
        adapter = _replacing(box, add_wireguard_server=AsyncMock(side_effect=_refused()))

    result = await _push(adapter)

    assert not result.success
    adapter._api.apply_wireguard_changes.assert_awaited_once()


# ── gate 10 ────────────────────────────────────────────────────────


def _pfsense_closing(monkeypatch: Any, sent: list[str]) -> PfSenseAdapter:
    """A pfSense whose real client sends the tunnel add, and whose connection closes
    after the request left (``httpx.CloseError``; the client wraps it as a connection
    error). Replacing: the side pushed before was removed first."""
    import app.adapters.pfsense.client as pf_client

    monkeypatch.setattr(pf_client, "_is_adapter_read_only", lambda: False)

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.method} {request.url.path}")
        if request.method == "POST" and request.url.path.endswith("/vpn/wireguard/tunnel"):
            raise httpx.CloseError("the connection closed after the request left")
        if request.url.path.endswith("/vpn/wireguard/settings"):
            return httpx.Response(200, json={"data": {"enable": True}})
        if request.url.path.endswith("/vpn/wireguard/tunnels"):
            return httpx.Response(200, json={"data": []})
        if request.url.path.endswith("/vpn/wireguard/peers"):
            return httpx.Response(200, json={"data": [{"id": 0, "descr": side_name(TUNNEL)}]})
        return httpx.Response(200, json={"data": {}})

    adapter = PfSenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )
    adapter._remove_wireguard_side = AsyncMock(  # type: ignore[method-assign]
        side_effect=lambda _name, _force, removed: removed.append("wg_peer:old")
    )
    return adapter


async def test_a_pfsense_replacement_whose_connection_closed_is_not_applied(monkeypatch) -> None:
    """a connection that closed after the tunnel add left was taken for
    a refusal here (the write ledger counts it as possibly made), so the apply was sent
    and the answer said the box had no side now."""
    sent: list[str] = []
    adapter = _pfsense_closing(monkeypatch, sent)

    result = await _push(adapter)

    assert any(s.startswith("POST ") and s.endswith("/vpn/wireguard/tunnel") for s in sent), sent
    assert result.error_code == OUTCOME_UNKNOWN
    assert "so it may still be running" in result.error
    assert not any("apply" in s for s in sent), sent


async def test_an_opnsense_template_push_applies_nothing_after_an_unknown_peer(
    monkeypatch,
) -> None:
    """the server was made and the peer add lost its answer; the
    reconfigure still went out, putting a half-made side in effect."""
    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, {"result": "saved", "uuid": "srv-1"}, sent)
    adapter._api.add_wireguard_peer = AsyncMock(side_effect=_lost())  # type: ignore[method-assign]

    result = await adapter.push_vpn_config(
        "aa:bb",
        {
            "vpn_type": "wireguard",
            "tunnel_id": TUNNEL,
            "server": {"name": "wg", "port": "51820"},
            "peer": {"name": "far", "pubkey": "x"},
        },
    )

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    assert any(p.endswith("/addServer") for p in sent)
    assert not any("reconfigure" in p for p in sent), sent


# ── an add RouterOS answered without the row it made ──────────

#: The row RouterOS answers an add with (its name is not compared when absent; one
#: naming another row is no answer: piece 2's ``_created_id``).
_ROUTEROS_ROW = {".id": "*21"}


def _routeros_answering(monkeypatch: Any, interface: Any, peer: Any, sent: list[str]) -> Any:
    """A real RouterOS client over a mock transport: listings empty, each add
    answered with ``interface`` / ``peer`` (a function making the response)."""
    import app.adapters.mikrotik.client as mt_client

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.method} {request.url.path}")
        if request.method == "GET":
            return httpx.Response(200, json=[])
        if request.method == "PUT":
            made = peer if request.url.path.endswith("/peers") else interface
            return made()
        return httpx.Response(204)

    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )
    return adapter


_WITHOUT_A_ROW = [
    pytest.param(lambda: httpx.Response(201), id="empty 201"),
    pytest.param(lambda: httpx.Response(202), id="empty 202"),
    pytest.param(lambda: httpx.Response(200, json={}), id="an empty object"),
    pytest.param(lambda: httpx.Response(200, json={"ret": " "}), id="a blank old-style id"),
    pytest.param(lambda: httpx.Response(200, json=[]), id="a list"),
    pytest.param(lambda: httpx.Response(201, json={".id": " "}), id="a blank id"),
]


@pytest.mark.parametrize("without", _WITHOUT_A_ROW)
async def test_a_routeros_interface_add_answered_without_its_row_may_have_landed(
    monkeypatch, without
) -> None:
    """RouterOS answers an add with the row it made (``.id`` included). An empty or
    other answer was taken as made: the group counted the side applied."""
    sent: list[str] = []
    adapter = _routeros_answering(
        monkeypatch, without, lambda: httpx.Response(201, json=_ROUTEROS_ROW), sent
    )

    result = await _push(adapter)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    assert "PUT /rest/interface/wireguard/peers" not in sent


@pytest.mark.parametrize("without", _WITHOUT_A_ROW)
async def test_a_routeros_peer_add_answered_without_its_row_may_have_landed(
    monkeypatch, without
) -> None:
    sent: list[str] = []
    adapter = _routeros_answering(
        monkeypatch, lambda: httpx.Response(201, json=_ROUTEROS_ROW), without, sent
    )

    result = await _push(adapter)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert "PUT /rest/interface/wireguard/peers" in sent


async def test_a_routeros_interface_add_refused_is_a_plain_refusal() -> None:
    """An add RouterOS refused made nothing: still a plain refusal, not unsettled (the
    side counts as possibly made only once an add was answered)."""
    from app.adapters.mikrotik.client import MikroTikAPIError

    adapter = _mikrotik(
        add_wireguard_interface=AsyncMock(side_effect=MikroTikAPIError("invalid value", 400))
    )

    result = await _push(adapter)

    assert not result.success
    assert result.error_code == "WIREGUARD_PUSH_FAILED"
    adapter._api.add_wireguard_peer.assert_not_awaited()


async def test_a_routeros_side_answered_with_its_rows_is_configured(monkeypatch) -> None:
    sent: list[str] = []
    row = lambda: httpx.Response(201, json=_ROUTEROS_ROW)  # noqa: E731
    adapter = _routeros_answering(monkeypatch, row, row, sent)

    result = await _push(adapter)

    assert result.success, result.error


# ── RouterOS writes accepted, not confirmed ──────────────────


def _routeros_removing(monkeypatch: Any, removal: Any, sent: list[str]) -> Any:
    """A real RouterOS client over a mock transport listing one tunnel side (its peer
    and interface), each removal answered with ``removal``."""
    import app.adapters.mikrotik.client as mt_client
    from app.adapters.wireguard_link import side_name

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    name = side_name(TUNNEL)

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.method} {request.url.path}")
        if request.url.path.endswith("/interface/wireguard/peers"):
            return httpx.Response(200, json=[{".id": "*7", "interface": name}])
        if request.url.path.endswith("/interface/wireguard"):
            return httpx.Response(200, json=[{".id": "*8", "name": name}])
        return removal()

    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )
    return adapter


async def test_a_routeros_removal_accepted_without_confirmation_is_unsettled(
    monkeypatch,
) -> None:
    """A removal answered 202 (accepted, not done) counted as made: the teardown could
    drop its record while the router kept the side."""
    sent: list[str] = []
    adapter = _routeros_removing(monkeypatch, lambda: httpx.Response(202), sent)

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN


async def test_a_routeros_removal_it_confirms_is_made(monkeypatch) -> None:
    sent: list[str] = []
    adapter = _routeros_removing(monkeypatch, lambda: httpx.Response(200, json=[]), sent)

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success, result.error
    assert result.data["removed"] == ["wg_peer:*7", "wg_interface:s2s-fsdn5d2c0c55e7e0"]


@pytest.mark.parametrize("without", _WITHOUT_A_ROW)
@pytest.mark.parametrize("which", ["interface", "address"])
async def test_a_routeros_vlan_add_answered_without_its_row_may_have_landed(
    monkeypatch, without, which
) -> None:
    """A VLAN interface or its address answered without the row it made counted as
    made: a distribution went on to its next member."""
    sent: list[str] = []
    row = lambda: httpx.Response(201, json=_ROUTEROS_ROW)  # noqa: E731
    adapter = _routeros_answering(monkeypatch, row, row, sent)

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.method} {request.url.path}")
        if request.method == "GET":
            if request.url.path.endswith("/interface/vlan"):
                return httpx.Response(200, json=[])  # no VLAN interface yet
            return httpx.Response(200, json=[{".id": "*1", "name": "ether2"}])
        if request.url.path.endswith("/interface/vlan"):
            return without() if which == "interface" else row()
        return without() if which == "address" else row()

    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )

    result = await adapter.create_vlan_interface(
        40, "vlan40", "198.51.100.0/24", "198.51.100.1", parent_if="ether2"
    )

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert "PUT /rest/interface/vlan" in sent


async def test_a_routeros_vlan_interface_whose_address_failed_keeps_its_id(monkeypatch) -> None:
    """the interface was made and its address
    refused; the unresolved answer lost the interface's id, so the check that follows
    could not tell which interface the change made."""
    from app.services.adapter_staging import _kept_unknown_answer

    sent: list[str] = []
    row = lambda: httpx.Response(201, json=_ROUTEROS_ROW)  # noqa: E731
    adapter = _routeros_answering(monkeypatch, row, row, sent)

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.method} {request.url.path}")
        if request.method == "GET":
            if request.url.path.endswith("/interface/vlan"):
                return httpx.Response(200, json=[])
            return httpx.Response(200, json=[{".id": "*1", "name": "ether2"}])
        if request.url.path.endswith("/interface/vlan"):
            return row()
        return httpx.Response(400, json={"error": 400, "message": "Bad Request"})

    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )

    result = await adapter.create_vlan_interface(
        40, "vlan40", "198.51.100.0/24", "198.51.100.1", parent_if="ether2"
    )

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert result.data == {
        "vlan_id": 40,
        "interface_name": "vlan40",
        "made": "vlan_interface",
        "interface_id": "*21",
        "parent": "ether2",
    }
    assert '"*21"' in repr(_kept_unknown_answer(result)).replace("'", '"')


# ── an OPNsense server add whose outcome is unknown ──────────


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(RecursionError("maximum recursion depth exceeded"), id="unreadable"),
        pytest.param(RuntimeError("connection reset"), id="anything not a refusal"),
    ],
)
async def test_an_opnsense_template_push_stops_after_an_unknown_server(
    monkeypatch, failure
) -> None:
    """The server branch kept ``answer_lost``: a failure the write ledger counts as
    possibly made, but not a lost answer by that test, went on to the peer and the
    reconfigure. Now it stops there, unknown."""
    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, {"result": "saved", "uuid": "srv-1"}, sent)
    adapter._api.add_wireguard_server = AsyncMock(side_effect=failure)  # type: ignore[method-assign]
    adapter._api.add_wireguard_peer = AsyncMock()  # type: ignore[method-assign]

    result = await adapter.push_vpn_config(
        "aa:bb",
        {
            "vpn_type": "wireguard",
            "tunnel_id": TUNNEL,
            "server": {"name": "wg", "port": "51820"},
            "peer": {"name": "far", "pubkey": "x"},
        },
    )

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    adapter._api.add_wireguard_peer.assert_not_awaited()
    assert not any("reconfigure" in p for p in sent), sent


async def test_an_opnsense_server_the_box_refused_is_a_plain_failure(monkeypatch) -> None:
    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, {"result": "saved", "uuid": "srv-1"}, sent)
    adapter._api.add_wireguard_server = AsyncMock(  # type: ignore[method-assign]
        side_effect=AdapterRefusedError("validation failed")
    )

    result = await adapter.push_vpn_config(
        "aa:bb",
        {
            "vpn_type": "wireguard",
            "tunnel_id": TUNNEL,
            "server": {"name": "wg", "port": "51820"},
        },
    )

    assert not result.success
    assert result.error_code != OUTCOME_UNKNOWN


# ── the distribution's RouterOS writes, confirmed ────────────

_NO_ROW = [
    pytest.param({}, id="an empty answer"),
    pytest.param([], id="a list"),
    pytest.param({".id": " "}, id="a blank id"),
    pytest.param({".id": "", "ret": "*1"}, id="an empty id beside an old-style one"),
    pytest.param(None, id="nothing"),
]


def _routeros_scope(**answers: Any) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_dhcp_servers = AsyncMock(return_value=[])
    api.get_ip_pools = AsyncMock(return_value=[])
    api.get_dhcp_networks = AsyncMock(return_value=[])
    for name in ("add_ip_pool", "add_dhcp_network", "add_dhcp_server"):
        answer = answers.get(name, {".id": f"*{name}"})
        mock = AsyncMock(side_effect=answer) if isinstance(answer, Exception) else None
        setattr(api, name, mock or AsyncMock(return_value=answer))
    for name in ("delete_ip_pool", "delete_dhcp_network", "delete_dhcp_server"):
        setattr(api, name, answers.get(name) or AsyncMock(return_value=[]))
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def _scope(adapter: MikroTikAdapter) -> Any:
    return await adapter.create_dhcp_scope(
        interface="ether1",
        range_start="10.0.0.10",
        range_end="10.0.0.50",
        subnet="10.0.0.0/24",
        gateway="10.0.0.1",
    )


@pytest.mark.parametrize("add", ["add_ip_pool", "add_dhcp_network", "add_dhcp_server"])
@pytest.mark.parametrize("answer", _NO_ROW)
async def test_a_routeros_dhcp_scope_add_without_its_row_may_have_landed(
    add: str, answer: Any
) -> None:
    """An empty answer to the server add made no row id, and the scope was reported
    created: the distribution went on. What was confirmed before it is removed again;
    the row the router may have made without saying is left unknown."""
    adapter, api = _routeros_scope(**{add: answer})

    result = await _scope(adapter)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    order = ["add_ip_pool", "add_dhcp_network", "add_dhcp_server"]
    for later in order[order.index(add) + 1 :]:
        getattr(api, later).assert_not_awaited()
    assert api.delete_ip_pool.await_count == (add != "add_ip_pool")
    assert api.delete_dhcp_network.await_count == (add == "add_dhcp_server")


async def test_a_routeros_dhcp_scope_refused_and_removed_again_is_a_plain_refusal() -> None:
    from app.adapters.mikrotik.client import MikroTikAPIError

    adapter, api = _routeros_scope(add_dhcp_server=MikroTikAPIError("invalid value", 400))

    result = await _scope(adapter)

    assert not result.success
    assert result.error_code != OUTCOME_UNKNOWN
    assert api.delete_ip_pool.await_count == api.delete_dhcp_network.await_count == 1


async def test_a_routeros_dhcp_scope_whose_removal_failed_may_be_left() -> None:
    from app.adapters.mikrotik.client import MikroTikAPIError

    adapter, _api = _routeros_scope(
        add_dhcp_server=MikroTikAPIError("invalid value", 400),
        delete_ip_pool=AsyncMock(side_effect=MikroTikAPIError("busy", 400)),
    )

    result = await _scope(adapter)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN


async def test_a_routeros_dhcp_scope_answered_with_its_rows_is_made() -> None:
    adapter, _api = _routeros_scope(add_dhcp_server={"ret": "*S"})  # RouterOS 7.5 and earlier

    result = await _scope(adapter)

    assert result.success, result.error


_A_ROW: Any = {".id": "*E"}


def _routeros_lists(listing: Any, entry: Any = _A_ROW) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_firewall_address_lists = AsyncMock(return_value=listing)
    api.add_firewall_address_list = AsyncMock(return_value=entry)
    api.delete_firewall_address_list = AsyncMock(return_value=[])
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize("answer", _NO_ROW)
async def test_a_routeros_alias_entry_without_its_row_may_have_landed(answer: Any) -> None:
    adapter, api = _routeros_lists([], answer)

    result = await adapter.create_alias(name="cams", members=["10.0.0.1", "10.0.0.2"])

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert api.add_firewall_address_list.await_count == 1


@pytest.mark.parametrize(
    "listing",
    [
        {},
        {"error": "busy"},
        [{"list": "cams"}],
        pytest.param([{".id": "*1", "address": "10.0.0.1"}], id="a row without its list"),
        # a field that is there but cannot be matched.
        pytest.param([{".id": "*9", "list": " ", "address": "10.0.0.1"}], id="a blank list"),
        pytest.param([{".id": "*9", "list": 7, "address": "10.0.0.1"}], id="a list not text"),
        pytest.param([{".id": 9, "list": "cams", "address": "10.0.0.1"}], id="an id not text"),
    ],
)
async def test_a_routeros_alias_believes_only_a_listing_of_rows(listing: Any) -> None:
    """An empty answer (RouterOS turns an empty body into ``{}``) is not "no entries":
    the removal said the list was gone and a rollback finished with it there; the
    create added a second copy of a list the router already had."""
    adapter, api = _routeros_lists(listing)

    removal = await adapter.delete_alias(name="cams")
    create = await adapter.create_alias(name="cams", members=["10.0.0.1"])

    assert not removal.success and not create.success
    api.delete_firewall_address_list.assert_not_awaited()
    api.add_firewall_address_list.assert_not_awaited()


async def test_a_routeros_alias_removal_that_stopped_partway_may_have_left_entries() -> None:
    from app.adapters.mikrotik.client import MikroTikAPIError

    rows = [{".id": f"*{i}", "list": "cams", "address": f"10.0.0.{i}"} for i in (1, 2)]
    adapter, api = _routeros_lists(rows)
    api.delete_firewall_address_list = AsyncMock(side_effect=[[], MikroTikAPIError("busy", 400)])
    for menu in ("filter", "nat", "mangle", "raw"):  # no rule matches by the list
        setattr(api, f"get_firewall_{menu}_rules", AsyncMock(return_value=[]))

    result = await adapter.delete_alias(name="cams")

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN


@pytest.mark.parametrize("answer", _NO_ROW)
async def test_a_routeros_bridge_vlan_without_its_row_may_have_landed(answer: Any) -> None:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=[{"name": "bridge1"}])
    api.get_bridge_vlans = AsyncMock(return_value=[])
    api.add_bridge_vlan = AsyncMock(return_value=answer)
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.create_vlan(20, name="guest")

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN


@pytest.mark.parametrize(
    "listing",
    [
        {},
        {"error": "busy"},
        [{"vlan-id": "30"}],
        # a row with its id but not what it is matched by was read as
        # "not that VLAN" (already absent) or "not on that interface" (skipped).
        pytest.param([{".id": "*7"}], id="a row without its match fields"),
        # a blank tag read as VLAN 0 (already absent); an interface
        # that is not text left its address behind the deleted interface.
        pytest.param(
            [{".id": "*7", "vlan-id": "", "name": "vlan30", "interface": 123}],
            id="a blank tag, an interface not text",
        ),
        pytest.param(
            [{".id": "*7", "vlan-id": "5000", "name": "vlan30", "interface": " "}],
            id="a tag out of range, a blank interface",
        ),
        pytest.param(
            [{".id": 7, "vlan-id": "30", "name": "vlan30", "interface": "vlan30"}],
            id="an id not text",
        ),
    ],
)
@pytest.mark.parametrize("which", ["interfaces", "addresses"])
async def test_a_routeros_vlan_removal_believes_only_a_listing_of_rows(
    listing: Any, which: str
) -> None:
    """VLAN-interface removal read an empty answer as no interface and reported it
    already absent: a rollback finished with the interface still there."""
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    vlans = [{".id": "*7", "vlan-id": "30", "name": "vlan30"}]
    api.get_vlan_interfaces = AsyncMock(return_value=listing if which == "interfaces" else vlans)
    api.get_ip_addresses = AsyncMock(return_value=listing if which == "addresses" else [])
    api.delete_ip_address = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock(return_value=[])
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.delete_vlan_interface(vlan_id=30)

    assert not result.success
    api.delete_vlan_interface.assert_not_awaited()
    api.delete_ip_address.assert_not_awaited()
    # nothing was sent, so nothing is unknown.
    assert result.error_code != OUTCOME_UNKNOWN


async def test_a_routeros_vlan_removal_that_stopped_partway_may_have_left_part() -> None:
    from app.adapters.mikrotik.client import MikroTikAPIError

    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_vlan_interfaces = AsyncMock(
        return_value=[{".id": "*7", "vlan-id": "30", "name": "vlan30"}]
    )
    api.get_ip_addresses = AsyncMock(
        return_value=[{".id": "*3", "interface": "vlan30", "address": "10.30.0.1/24"}]
    )
    api.delete_ip_address = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock(side_effect=MikroTikAPIError("busy", 400))
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.delete_vlan_interface(vlan_id=30)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN


# ── every RouterOS listing a removal or a lookup relies on ───

_SERVER = {
    ".id": "*S",
    "name": "FreeSdn_ether1",
    "interface": "ether1",
    "address-pool": "FreeSdn_ether1_pool",
}
_POOL = {".id": "*P", "name": "FreeSdn_ether1_pool"}
_NETWORK = {".id": "*N", "address": "10.0.0.0/24", "comment": "FreeSdn managed – ether1"}


def _routeros_scope_removal(**listings: Any) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_dhcp_servers = AsyncMock(return_value=listings.get("servers", [_SERVER]))
    api.get_ip_pools = AsyncMock(return_value=listings.get("pools", [_POOL]))
    api.get_dhcp_networks = AsyncMock(return_value=listings.get("networks", [_NETWORK]))
    api.get_interfaces = AsyncMock(return_value=listings.get("interfaces", []))
    api.get_vlan_interfaces = AsyncMock(
        return_value=listings.get("vlans", [{".id": "*7", "vlan-id": "30", "name": "guest"}])
    )
    for name in ("delete_dhcp_server", "delete_ip_pool", "delete_dhcp_network"):
        setattr(api, name, AsyncMock(return_value=[]))
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize(
    ("which", "listing"),
    [
        pytest.param("servers", {}, id="servers empty"),
        pytest.param("servers", [{".id": "*S"}], id="a server without its interface"),
        pytest.param("pools", {}, id="pools empty"),
        pytest.param("pools", [{".id": "*P"}], id="a pool without its name"),
        pytest.param("networks", {}, id="networks empty"),
        pytest.param("networks", {"error": "busy"}, id="networks an error"),
        pytest.param("networks", [{"comment": "FreeSdn managed – ether1"}], id="no id"),
    ],
)
async def test_a_routeros_dhcp_scope_removal_believes_only_a_listing_of_rows(
    which: str, listing: Any
) -> None:
    """the server, pool and network lookups read an empty answer as
    no rows. An empty network listing after the server and pool went reported the
    scope removed: the distribution's rollback finished with the network left."""
    adapter, api = _routeros_scope_removal(**{which: listing})

    result = await adapter.delete_dhcp_scope("ether1")

    assert not result.success
    api.delete_dhcp_network.assert_not_awaited()
    if which == "servers":  # nothing was removed: a plain failure
        api.delete_dhcp_server.assert_not_awaited()
        assert result.error_code != "PARTIAL_DELETE"
    else:
        api.delete_dhcp_server.assert_awaited_once()
        assert result.error_code == "PARTIAL_DELETE"


@pytest.mark.parametrize(
    "server",
    [
        pytest.param({k: v for k, v in _SERVER.items() if k != ".id"}, id="without its id"),
        # Whose it is cannot be told (review of 12-29).
        pytest.param({k: v for k, v in _SERVER.items() if k != "name"}, id="without its name"),
        # an id that is not text was sent as one; a pool that reads
        # blank left the pool behind and the scope said removed.
        pytest.param({**_SERVER, ".id": 5}, id="an id that is not text"),
        pytest.param({**_SERVER, "address-pool": " "}, id="blank pool"),
        pytest.param(
            {k: v for k, v in _SERVER.items() if k != "address-pool"}, id="without its pool"
        ),
    ],
)
async def test_a_routeros_dhcp_server_it_cannot_read_whole_removes_nothing(server: Any) -> None:
    """A server is found by its interface; one listed without a usable id or pool is
    still there, and nothing of its scope is removed."""
    adapter, api = _routeros_scope_removal(servers=[server])

    result = await adapter.delete_dhcp_scope("ether1")

    assert not result.success
    assert result.error_code not in ("PARTIAL_DELETE", OUTCOME_UNKNOWN)
    for name in ("delete_dhcp_server", "delete_ip_pool", "delete_dhcp_network"):
        getattr(api, name).assert_not_awaited()


@pytest.mark.parametrize("server_id", [5, " ", None])
async def test_a_routeros_dhcp_server_without_a_usable_id_is_not_disabled(server_id: Any) -> None:
    """suppressing DHCP sent the server's id unchecked."""
    server = {"interface": "guest", "address-pool": "p"}
    if server_id is not None:
        server[".id"] = server_id
    adapter, api = _routeros_scope_removal(servers=[server])
    api.update_dhcp_server = AsyncMock(return_value=[])

    result = await adapter.suppress_dhcp(30)

    assert not result.success
    api.update_dhcp_server.assert_not_awaited()


async def test_a_routeros_dhcp_scope_removal_with_its_rows_is_made() -> None:
    adapter, api = _routeros_scope_removal()

    result = await adapter.delete_dhcp_scope("ether1")

    assert result.success, result.error
    for name in ("delete_dhcp_server", "delete_ip_pool", "delete_dhcp_network"):
        getattr(api, name).assert_awaited_once()


@pytest.mark.parametrize(
    ("which", "listing"),
    [
        pytest.param("interfaces", {}, id="interfaces empty"),
        pytest.param("interfaces", [{".id": "*1"}], id="an interface without its name"),
        pytest.param("vlans", {}, id="VLANs empty"),
        pytest.param("vlans", [{".id": "*7", "name": "guest"}], id="a VLAN without its tag"),
    ],
)
async def test_a_routeros_dhcp_scope_on_a_vlan_believes_only_a_listing_of_rows(
    which: str, listing: Any
) -> None:
    """The distribution names a VLAN's interface ``vlan<id>``: the interface it means
    is looked up first, and an empty answer named no interface at all."""
    adapter, api = _routeros_scope_removal(**{which: listing})

    result = await adapter.delete_dhcp_scope("vlan30")

    assert not result.success
    api.delete_dhcp_server.assert_not_awaited()
    api.get_dhcp_servers.assert_not_awaited()


async def test_a_routeros_vlan_removal_by_id_believes_only_a_listing_of_rows() -> None:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_vlan_interfaces = AsyncMock(return_value={})
    api.get_ip_addresses = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock(return_value=[])
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.delete_vlan_interface(iface_id="*7")

    assert not result.success
    api.delete_vlan_interface.assert_not_awaited()


async def test_a_routeros_vlan_removal_by_id_with_addresses_it_cannot_read_sends_nothing() -> None:
    """the removal counted as started before it read the addresses on
    the interface; a listing it could not read made the outcome unknown with nothing
    sent."""
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_vlan_interfaces = AsyncMock(return_value=[{".id": "*7", "name": "vlan30"}])
    api.get_ip_addresses = AsyncMock(return_value={})
    api.delete_ip_address = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock(return_value=[])
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.delete_vlan_interface(iface_id="*7")

    assert not result.success
    assert result.error_code != OUTCOME_UNKNOWN
    api.delete_ip_address.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()


# ── a bridge VLAN listing with a row it cannot read ───────────


def _routeros_vlan_delete(bridge_rows: Any) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_bridge_vlans = AsyncMock(return_value=bridge_rows)
    api.delete_bridge_vlan = AsyncMock(return_value=[])
    # An unrelated L3 interface with the same tag, which a fall-through deleted.
    api.get_vlan_interfaces = AsyncMock(
        return_value=[{".id": "*9", "vlan-id": "30", "name": "vlan30"}]
    )
    api.get_ip_addresses = AsyncMock(
        return_value=[{".id": "*3", "interface": "vlan30", "address": "10.30.0.1/24"}]
    )
    api.delete_ip_address = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock(return_value=[])
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize(
    "row",
    [
        pytest.param({".id": "*7", "bridge": "bridge1"}, id="without its VLANs"),
        pytest.param({".id": "*7", "bridge": "bridge1", "vlan-ids": " "}, id="blank VLANs"),
        pytest.param({".id": "*7", "bridge": "bridge1", "vlan-ids": 30}, id="VLANs not text"),
        pytest.param(
            {".id": "*7", "bridge": "bridge1", "vlan-ids": "20;30"}, id="VLANs it cannot read"
        ),
        pytest.param({"bridge": "bridge1", "vlan-ids": "30"}, id="without its id"),
        # a list the check read one way and the matcher another.
        pytest.param(
            {".id": "*7", "bridge": "bridge1", "vlan-ids": "3 0"}, id="a space inside a tag"
        ),
        pytest.param(
            {".id": "*7", "bridge": "bridge1", "vlan-ids": "20,3 0"}, id="a token it cannot read"
        ),
        pytest.param({".id": "*7", "bridge": "bridge1", "vlan-ids": "0"}, id="tag 0"),
        pytest.param({".id": "*7", "bridge": "bridge1", "vlan-ids": "30-4095"}, id="past 4094"),
    ],
)
async def test_a_routeros_bridge_vlan_row_it_cannot_read_deletes_nothing(row: Any) -> None:
    """a bridge VLAN entry without a VLAN list it could read was taken
    as "not this VLAN", and the delete fell through to an unrelated L3 interface with
    the same tag (and its addresses)."""
    adapter, api = _routeros_vlan_delete([row])

    result = await adapter.delete_vlan(30)

    assert not result.success
    assert result.error_code != OUTCOME_UNKNOWN
    api.delete_bridge_vlan.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()
    api.delete_ip_address.assert_not_awaited()


async def test_a_routeros_bridge_vlan_entry_it_reads_is_deleted() -> None:
    adapter, api = _routeros_vlan_delete(
        [
            {".id": "*7", "bridge": "bridge1", "vlan-ids": "30"},
            {".id": "*8", "bridge": "bridge1", "vlan-ids": "40, 50-60"},
        ]
    )

    result = await adapter.delete_vlan(30)

    assert result.success
    api.delete_bridge_vlan.assert_awaited_once()
    assert api.delete_bridge_vlan.await_args.args[0] == "*7"
    api.delete_vlan_interface.assert_not_awaited()




async def test_the_undo_of_a_bridge_vlan_never_removes_an_interface_with_its_tag() -> None:
    """The distribution made a bridge VLAN entry; it is gone, and an independent L3
    interface carries the same tag: the undo removes nothing (a plain delete falls
    through to the interface)."""
    adapter, api = _routeros_vlan_delete([])

    undo = await adapter.delete_vlan(30, bridge_only=True)

    assert undo.success and undo.data["already_absent"] is True
    api.delete_vlan_interface.assert_not_awaited()
    api.delete_ip_address.assert_not_awaited()

    plain = await adapter.delete_vlan(30)

    assert plain.success
    api.delete_vlan_interface.assert_awaited_once()


async def test_a_routeros_limb_vlan_says_what_it_made() -> None:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=[{"name": "bridge1"}])
    api.get_bridge_vlans = AsyncMock(return_value=[])
    api.add_bridge_vlan = AsyncMock(return_value={".id": "*A"})
    adapter._api = api  # type: ignore[assignment]

    bridge = await adapter.create_vlan(30)

    assert bridge.success, bridge.error
    assert bridge.data["made"] == "bridge_vlan"

    api.get_bridge_interfaces = AsyncMock(return_value=[])
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    api.add_vlan_interface = AsyncMock(return_value={".id": "*B"})

    interface = await adapter.create_vlan(30, parent_if="ether1")

    assert interface.success, interface.error
    assert interface.data["made"] == "vlan_interface"

    api.get_vlan_interfaces = AsyncMock(
        return_value=[{".id": "*B", "vlan-id": "30", "name": "vlan30", "interface": "ether1"}]
    )

    there = await adapter.create_vlan(30, parent_if="ether1")

    assert there.success and there.data.get("already_existed") is True
    assert "made" not in there.data


@pytest.mark.parametrize("where", ["the interfaces", "the addresses"])
async def test_a_routeros_vlan_removal_whose_read_timed_out_sent_nothing(where: str) -> None:
    """a read that timed out before anything was sent made
    the removal an unknown outcome."""
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    rows = [{".id": "*7", "vlan-id": "30", "name": "vlan30"}]
    api.get_vlan_interfaces = AsyncMock(
        side_effect=httpx.ReadTimeout("slow") if where == "the interfaces" else None,
        return_value=rows,
    )
    api.get_ip_addresses = AsyncMock(side_effect=httpx.ReadTimeout("slow"))
    api.delete_ip_address = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock(return_value=[])
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.delete_vlan_interface(vlan_id=30)

    assert not result.success
    assert result.error_code != OUTCOME_UNKNOWN
    api.delete_ip_address.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(202, {"status": "ok", "data": {}}, id="HTTP 202"),
        pytest.param(200, {"code": 202, "status": "ok", "data": {}}, id="code 202"),
    ],
)
async def test_a_pfsense_write_only_accepted_may_have_landed(monkeypatch, status, body) -> None:
    """a 202 passed the acknowledgement check, and a WireGuard apply
    answered so finished a tunnel change pfSense had only accepted."""
    import app.adapters.pfsense.client as pf_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(pf_client, "_is_adapter_read_only", lambda: False)
    client = pf_client.PfSenseClient("192.0.2.1", api_key="fixture-key")
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(status, json=body)),
    )

    with pytest.raises(pf_client.PfSenseAPIError) as wrote:
        await client._request("POST", "/vpn/wireguard/apply", data={}, force=True)

    assert outcome_is_unknown(wrote.value)




def _routeros_bridges(rows: list[dict[str, Any]]) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_bridge_vlans = AsyncMock(return_value=rows)
    api.delete_bridge_vlan = AsyncMock()
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock()
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_a_routeros_bridge_vlan_create_names_the_entry_it_made() -> None:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=[{"name": "bridge1"}])
    api.get_bridge_vlans = AsyncMock(return_value=[])
    api.add_bridge_vlan = AsyncMock(return_value={".id": "*A"})
    adapter._api = api  # type: ignore[assignment]

    made = await adapter.create_vlan(30)

    assert made.success, made.error
    assert (made.data["entry_id"], made.data["bridge"]) == ("*A", "bridge1")


async def test_a_routeros_bridge_vlan_undo_removes_the_entry_it_made_only() -> None:
    """The distribution made VLAN 30 on bridge A while bridge B carries VLAN 30 too;
    A's entry was removed by hand. The undo found one entry with the tag, B's, and
    deleted it. It removes the entry its create named, by id and bridge."""
    adapter, api = _routeros_bridges([{".id": "*7", "bridge": "bridgeB", "vlan-ids": "30"}])

    gone = await adapter.delete_vlan(30, bridge_only=True, bridge="bridgeA", entry_id="*5")

    assert gone.success and gone.data["already_absent"] is True
    assert "left_in_place" not in gone.data
    api.delete_bridge_vlan.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()

    # Made again on its own bridge, by a later run or by hand: left, and said (E1641).
    adapter, api = _routeros_bridges([{".id": "*8", "bridge": "bridgeA", "vlan-ids": "30"}])
    again = await adapter.delete_vlan(30, bridge_only=True, bridge="bridgeA", entry_id="*5")
    assert again.success and "VLAN 30 again (bridgeA)" in again.data["left_in_place"]
    api.delete_bridge_vlan.assert_not_awaited()

    adapter, api = _routeros_bridges(
        [
            {".id": "*5", "bridge": "bridgeA", "vlan-ids": "30"},
            {".id": "*7", "bridge": "bridgeB", "vlan-ids": "30"},
        ]
    )

    mine = await adapter.delete_vlan(30, bridge_only=True, bridge="bridgeA", entry_id="*5")

    assert mine.success, mine.error
    assert api.delete_bridge_vlan.await_args.args == ("*5",)


@pytest.mark.parametrize(
    "row",
    [
        {".id": "*5", "bridge": "bridgeB", "vlan-ids": "30"},
        {".id": "*5", "bridge": "bridgeA", "vlan-ids": "30,40"},
        {".id": "*5", "bridge": "bridgeA", "vlan-ids": "40"},
        {".id": "*5", "vlan-ids": "30"},
    ],
    ids=["other bridge", "shared", "other tag", "no bridge"],
)
async def test_a_routeros_bridge_entry_changed_since_it_was_made_is_not_removed(row) -> None:
    adapter, api = _routeros_bridges([row])

    changed = await adapter.delete_vlan(30, bridge_only=True, bridge="bridgeA", entry_id="*5")

    assert not changed.success
    assert changed.error_code == "BRIDGE_VLAN_CHANGED"
    api.delete_bridge_vlan.assert_not_awaited()


async def test_routeros_dhcp_suppression_refuses_a_tag_on_two_interfaces() -> None:
    """DHCP suppression took the first interface carrying the tag: with VLAN 30 on
    two parents it could turn off the other interface's DHCP server."""
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=[])  # two ports, no bridge
    api.get_vlan_interfaces = AsyncMock(
        return_value=[
            {".id": "*1", "vlan-id": "30", "name": "vlan30-a", "interface": "ether1"},
            {".id": "*2", "vlan-id": "30", "name": "vlan30-b", "interface": "ether2"},
        ]
    )
    api.get_dhcp_servers = AsyncMock(
        return_value=[{".id": "*9", "interface": "vlan30-a", "address-pool": "p30"}]
    )
    api.update_dhcp_server = AsyncMock()
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.suppress_dhcp(30)

    assert not result.success
    assert result.error_code == "AMBIGUOUS_VLAN"
    api.update_dhcp_server.assert_not_awaited()


@pytest.mark.parametrize("body", [{"result": "ok"}, {"status": "ok"}, {}])
async def test_an_opnsense_write_only_accepted_may_have_landed(monkeypatch, body) -> None:
    """An HTTP 202 with ``result: ok`` passed as done, and a WireGuard reconfigure
    answered so finished a grouped change OPNsense had only accepted."""
    import app.adapters.opnsense.client as opn_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client.max_retries = 1
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(202, json=body)),
    )

    with pytest.raises(opn_client.OPNsenseUnsettledWriteError) as wrote:
        await client._request("POST", "/api/wireguard/service/reconfigure", data={}, force=True)

    assert outcome_is_unknown(wrote.value)


# ── gate 10, ───────────────────────────────────────────────────────

_UNCLEAR = [
    pytest.param(
        {"rows": [{"name": "", "ifname": ""}], "total": 1, "current": 1, "rowCount": -1},
        id="a row it cannot tell apart",
    ),
    pytest.param("text dump", id="no row list"),
    pytest.param({"rows": [], "total": 3, "current": 1, "rowCount": -1}, id="cut short"),
    pytest.param(
        {"rows": [], "total": 1.0, "current": 1, "rowCount": -1}, id="a total that is not a count"
    ),
    pytest.param(
        {
            "rows": [{"type": "peer", "ifname": "office", "name": ""}],
            "total": 1,
            "current": 1,
            "rowCount": -1,
        },
        id="an unnamed peer under a named instance",
    ),
]


@pytest.mark.parametrize("answer", _UNCLEAR)
async def test_an_opnsense_removal_with_nothing_saved_applies_nothing_it_cannot_tell(
    answer: Any,
) -> None:
    """with nothing of the tunnel saved, a running state that
    could not tell applied WireGuard and OpenVPN alike (a never-pushed tunnel's removal
    too), putting unrelated saved changes into effect., no ledger row is
    evidence enough to do that (a read that failed, an undo naming no side, a discarded
    or superseded row, a service changed since, a deletion from the gateway page). Each
    service's running state is read; where it cannot tell, the removal fails, nothing
    is applied, and FreeSDN keeps the tunnel's record."""
    adapter = _opnsense_with_side(
        get_wireguard_servers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_peers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_openvpn_instances=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_handshakes=AsyncMock(return_value=answer),
        get_openvpn_sessions=AsyncMock(return_value=answer),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    assert "WireGuard running state: " in result.error
    assert "OpenVPN running state: " in result.error
    assert result.error.count("nothing was applied. Check the gateway") == 2
    adapter._api.get_wireguard_handshakes.assert_awaited_once()
    adapter._api.get_openvpn_sessions.assert_awaited_once()
    adapter._api.apply_wireguard_changes.assert_not_awaited()
    adapter._api.apply_openvpn_changes.assert_not_awaited()


async def test_an_opnsense_side_running_by_its_name_is_applied() -> None:
    from app.adapters.opnsense.adapter import _tunnel_tag

    row = {"type": "interface", "ifname": f"fsdn-{_tunnel_tag(TUNNEL)}"}
    adapter = _opnsense_with_side(
        get_wireguard_servers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_peers=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        get_wireguard_handshakes=AsyncMock(
            return_value={"rows": [row, {"name": ""}], "total": 2, "current": 1, "rowCount": -1}
        ),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success, result.error
    adapter._api.apply_wireguard_changes.assert_awaited_once()
    adapter._api.apply_openvpn_changes.assert_not_awaited()
    adapter._api.get_openvpn_sessions.assert_awaited_once()


@pytest.mark.parametrize("kind", ["tunnel", "peer"])
async def test_a_pfsense_removal_with_nothing_saved_applies_nothing_it_cannot_tell(
    kind: str,
) -> None:
    """an unrelated running row with a blank description
    applied pfSense's WireGuard (every saved WireGuard change into effect).
    the removal fails, nothing is applied, FreeSDN keeps the record."""
    running = [{"id": 0, "descr": " "}]
    adapter = _pfsense_with_side(
        get_wireguard_peers=AsyncMock(return_value=[]),
        get_wireguard_tunnels=AsyncMock(return_value=[]),
        get_wireguard_tunnel_status=AsyncMock(return_value=running if kind == "tunnel" else []),
        get_wireguard_peer_status=AsyncMock(return_value=running if kind == "peer" else []),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and result.error_code == "VPN_RUNNING_STATE_UNCLEAR"
    adapter._api.apply_wireguard_changes.assert_not_awaited()


async def test_a_pfsense_side_running_by_its_name_beats_an_unnamed_row() -> None:
    """The side runs by its name in the peer listing; an unnamed tunnel row before it
    does not make the answer unclear."""
    from app.adapters.wireguard_link import side_name

    adapter = _pfsense_with_side(
        get_wireguard_peers=AsyncMock(return_value=[]),
        get_wireguard_tunnels=AsyncMock(return_value=[]),
        get_wireguard_tunnel_status=AsyncMock(return_value=[{"id": 0, "descr": ""}]),
        get_wireguard_peer_status=AsyncMock(return_value=[{"id": 0, "descr": side_name(TUNNEL)}]),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert result.success, result.error
    adapter._api.apply_wireguard_changes.assert_awaited_once()


# ── gate 10, ───────────────────────────────────────────────────────


def _opnsense_nothing_saved(**api: Any) -> OPNsenseAdapter:
    nothing: dict[str, Any] = {
        "get_wireguard_servers": AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        "get_wireguard_peers": AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        "get_openvpn_instances": AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
    }
    return _opnsense_with_side(**{**nothing, **api})


def _wg_name() -> str:
    from app.adapters.opnsense.adapter import _tunnel_tag

    return f"office-{_tunnel_tag(TUNNEL)}"


@pytest.mark.parametrize(
    ("rows", "applied", "clear"),
    [
        pytest.param(
            [
                {"type": "interface", "ifname": "office"},
                {"type": "peer", "ifname": "office", "name": ""},
            ],
            False,
            False,
            id="an unnamed peer is not known by its instance's name",
        ),
        pytest.param(
            [
                {"type": "interface", "ifname": "office"},
                {"type": "peer", "ifname": "office", "name": "laptop"},
            ],
            False,
            True,
            id="a peer named someone else's",
        ),
        pytest.param(
            [
                {"type": "interface", "ifname": "office"},
                {"type": "peer", "ifname": "office", "name": "@"},
            ],
            False,
            True,
            id="any own name tells it apart",
        ),
        pytest.param(
            [{"type": "peer", "ifname": "office", "name": "PEER"}],
            True,
            True,
            id="the side's peer under another's instance",
        ),
        pytest.param(
            [{"type": "interface", "ifname": "IFACE", "name": ""}],
            True,
            True,
            id="the side's instance",
        ),
        pytest.param(
            [
                {"type": "interface", "ifname": TUNNEL},
                {"type": "peer", "ifname": "x", "name": f"x {TUNNEL}"},
            ],
            False,
            True,
            id="the tunnel id in a name is not the name the push gave",
        ),
        pytest.param([{"ifname": "IFACE"}], False, False, id="a row of no known type"),
    ],
)
async def test_an_opnsense_wireguard_row_is_told_apart_by_its_own_name(
    rows: list[dict[str, Any]], applied: bool, clear: bool
) -> None:
    """a peer row's ``ifname`` is its instance's name,
    and an unnamed peer passed as known through it (a peer of the side still running
    read as gone, and its record was deleted). an interface row is named in
    ``ifname``, a peer row in ``name``; only the name the push gave is the side's."""
    rows = [
        {k: _wg_name() if v in ("PEER", "IFACE") else v for k, v in row.items()} for row in rows
    ]
    adapter = _opnsense_nothing_saved(
        get_wireguard_handshakes=AsyncMock(
            return_value={"rows": rows, "total": len(rows), "current": 1, "rowCount": -1}
        )
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="wireguard", made=PUSHED)

    assert result.success is clear, result.error
    if not clear:
        assert "cannot tell apart" in result.error and "Check the gateway" in result.error
    assert adapter._api.apply_wireguard_changes.await_count == (1 if applied else 0)


def _ovpn_row(rid: str, description: Any = None, **extra: Any) -> dict[str, Any]:
    row = {"type": "server", "id": rid, "is_client": None, **extra}
    if description is not None:
        row["description"] = description
    return row


MARK = f"[FreeSDN tunnel {TUNNEL}]"
#: The ids a WireGuard push's answer gave what it made: its undo removes those.
PUSHED = ("server-1", "peer-1")
SAVED = "0c55e7e3-1111-4c5a-9b1d-2a7e0c55e7e3"


@pytest.mark.parametrize(
    ("rows", "applied", "clear", "made"),
    [
        # the mark alone proves nothing.
        pytest.param(
            [_ovpn_row("u1", f"office {MARK}")], False, False, (), id="the side's mark, no id"
        ),
        pytest.param(
            [_ovpn_row("u1", f"office {MARK}")],
            True,
            True,
            ("u1",),
            id="the side by the id it made",
        ),
        pytest.param(
            [_ovpn_row("u1", f"Replacement for {TUNNEL}")],
            False,
            True,
            (),
            id="a description that only mentions the tunnel",
        ),
        pytest.param(
            [_ovpn_row(SAVED, f"office {MARK}")],
            False,
            False,
            (),
            id="the mark on a saved instance described otherwise",
        ),
        pytest.param(
            [_ovpn_row(SAVED, "")], False, True, (), id="a saved instance without a description"
        ),
        pytest.param(
            [_ovpn_row("u1", "")], False, False, (), id="an unsaved instance without a description"
        ),
        pytest.param(
            [_ovpn_row(f"{SAVED}_198.51.100.5:51234", is_client=True, common_name="laptop")],
            False,
            True,
            (),
            id="a client of a saved instance",
        ),
        pytest.param(
            [
                _ovpn_row("u2", "branch"),
                _ovpn_row("u2_198.51.100.5:51234", is_client=True, common_name="laptop"),
            ],
            False,
            True,
            (),
            id="a client of a running instance told apart",
        ),
        pytest.param(
            [
                _ovpn_row("u1", f"office {MARK}"),
                _ovpn_row("u1_198.51.100.5:51234", is_client=True, common_name="laptop"),
            ],
            True,
            True,
            ("u1",),
            id="a client of the side by the id it made",
        ),
        pytest.param(
            [_ovpn_row("u3_198.51.100.5:51234", is_client=True, common_name="laptop")],
            False,
            False,
            (),
            id="a client of an instance not listed",
        ),
        pytest.param(
            [_ovpn_row("198.51.100.5:51234", is_client=True)],
            False,
            False,
            (),
            id="a client row without its instance",
        ),
        # two marks tell two stories.
        pytest.param(
            [_ovpn_row("u9", f"Replacement for {MARK} [FreeSDN tunnel other]")],
            False,
            False,
            (),
            id="the mark, then another tunnel's",
        ),
        pytest.param(
            [_ovpn_row("u1", f"office {MARK} [FreeSDN tunnel other]")],
            True,
            True,
            ("u1",),
            id="the side by its id, another tunnel's mark appended",
        ),
        pytest.param(
            [_ovpn_row("u9", f"from [FreeSDN tunnel other] {MARK}")],
            False,
            False,
            (),
            id="the mark last, with another tunnel's",
        ),
        pytest.param(
            [_ovpn_row("u9", "office [FreeSDN tunnel other]")],
            False,
            True,
            (),
            id="another tunnel's instance, without this tunnel's mark",
        ),
        pytest.param(
            [_ovpn_row("u9", f"Replacement for {MARK}")],
            False,
            False,
            (),
            id="an instance FreeSDN did not make, described with the mark",
        ),
        pytest.param(
            [_ovpn_row("u9", f"{MARK} edited")], False, False, (), id="the mark, not last"
        ),
        pytest.param(
            [_ovpn_row("u9", f"office {MARK}  ")], False, False, (), id="the mark, then spaces"
        ),
        pytest.param(
            [_ovpn_row("u1", None)], True, True, ("u1",), id="the side by its id, undescribed"
        ),
        # a description that is not text.
        pytest.param(
            [_ovpn_row("u9", [f"office {MARK}"])], False, False, (), id="a description in a list"
        ),
        pytest.param(
            [_ovpn_row("u9", {"text": MARK})], False, False, (), id="a description in an object"
        ),
        pytest.param(
            [_ovpn_row("u1", [f"office {MARK}"])],
            True,
            True,
            ("u1",),
            id="the side by its id, a description in a list",
        ),
        # a running row without a usable id may be
        # the side's own, its description edited since: it cannot be told apart.
        pytest.param(
            [{"type": "server", "is_client": None, "description": "renamed by hand"}],
            False,
            False,
            ("u1",),
            id="no id, described otherwise",
        ),
        pytest.param([_ovpn_row("", "renamed by hand")], False, False, ("u1",), id="an empty id"),
        pytest.param(
            [_ovpn_row(" ", "renamed by hand")], False, False, (), id="a blank id, no id made"
        ),
        pytest.param(
            [{**_ovpn_row("x", "renamed by hand"), "id": 7}],
            False,
            False,
            ("7",),
            id="an id that is not text",
        ),
        # trimmed, it proved that ``u1`` ran.
        pytest.param(
            [_ovpn_row(" u1 ", "renamed by hand")],
            False,
            False,
            ("u1",),
            id="the side's id, spaced",
        ),
    ],
)
async def test_an_opnsense_openvpn_side_is_known_by_the_push_s_mark(
    rows: list[dict[str, Any]], applied: bool, clear: bool, made: tuple[str, ...]
) -> None:
    """the tunnel id anywhere in a running instance's
    description counted as the side (``Replacement for <id>``), and a running instance
    that is a saved instance described otherwise did not count as evidence against
    itself; Medium 5: an ordinary client session made an unrelated removal unclear.
    the push's mark, a saved instance is itself, a client is its instance's.
    an instance no longer saved is the side's by the id its push made (here
    ``u1``), never by its description alone. each case names the ids its push
    made (``made``), and a row without a usable id cannot be told apart."""
    adapter = _opnsense_nothing_saved(
        get_openvpn_instances=AsyncMock(
            return_value={
                "rows": [{"uuid": SAVED, "description": "remote office"}],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
        get_openvpn_sessions=AsyncMock(
            return_value={"rows": rows, "total": len(rows), "current": 1, "rowCount": -1}
        ),
        delete_openvpn_instance=AsyncMock(),
    )
    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="openvpn", made=made)

    assert result.success is clear, result.error
    if not clear:
        assert "cannot tell apart" in result.error and "Check the gateway" in result.error
    adapter._api.delete_openvpn_instance.assert_not_awaited()
    assert adapter._api.apply_openvpn_changes.await_count == (1 if applied else 0)


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        pytest.param(
            {"rows": [], "total": 1.0, "current": 1, "rowCount": -1},
            "not a count",
            id="a total of 1.0",
        ),
        pytest.param(
            {"rows": [], "total": "\u00b2", "current": 1, "rowCount": -1},
            "not a count",
            id="a total in another script",
        ),
        pytest.param(
            {"rows": [], "total": True, "current": 1, "rowCount": -1},
            "not a count",
            id="a total of true",
        ),
        pytest.param(
            {"rows": [], "total": None, "current": 1, "rowCount": -1},
            "not a count",
            id="a total of null",
        ),
        pytest.param(
            {"rows": ["row"], "total": 1, "current": 1, "rowCount": -1},
            "not an object",
            id="a row that is not an object",
        ),
        pytest.param(
            {"rows": None, "total": 0, "current": 1, "rowCount": -1},
            "without its rows",
            id="no row list",
        ),
        pytest.param({"rows": []}, "without its total", id="no total"),
        pytest.param(
            {"rows": [], "total": -1, "current": 1, "rowCount": -1},
            "not a count",
            id="a negative total",
        ),
        pytest.param(
            {
                "rows": [{"type": "interface", "ifname": "office"}],
                "total": 0,
                "current": 1,
                "rowCount": -1,
            },
            "more rows (1) than its total (0)",
            id="more rows than its total",
        ),
    ],
)
async def test_an_opnsense_running_listing_is_whole_before_anything_is_decided(
    answer: dict[str, Any], why: str
) -> None:
    """a ``total`` that was not an int passed as
    complete, and a row of the side was taken before the listing's total was checked.
    the listing is checked whole first, and that is said."""
    adapter = _opnsense_nothing_saved(get_wireguard_handshakes=AsyncMock(return_value=answer))

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="wireguard", made=PUSHED)

    assert not result.success
    assert why in result.error and "nothing was applied. Check the gateway" in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


async def test_an_opnsense_side_running_in_a_listing_cut_short_is_not_decided() -> None:
    row = {"type": "interface", "ifname": _wg_name()}
    adapter = _opnsense_nothing_saved(
        get_wireguard_handshakes=AsyncMock(
            return_value={"rows": [row], "total": 2, "current": 1, "rowCount": -1}
        )
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="wireguard", made=PUSHED)

    assert not result.success and "1 of 2 rows" in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize("total", [1.0, "\u00b2", True, -1])
async def test_an_opnsense_saved_search_with_a_total_that_is_no_count_removes_nothing(
    total: Any,
) -> None:
    adapter = _opnsense_nothing_saved(
        get_wireguard_servers=AsyncMock(
            return_value={"rows": [], "total": total, "current": 1, "rowCount": -1}
        )
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="wireguard", made=PUSHED)

    assert not result.success and "not a count" in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize(
    ("scope", "reads", "skipped"),
    [
        pytest.param(
            "wireguard",
            ("get_wireguard_servers", "get_wireguard_peers", "get_wireguard_handshakes"),
            ("get_openvpn_instances", "get_openvpn_sessions", "apply_openvpn_changes"),
            id="the undo of a WireGuard push",
        ),
        pytest.param(
            "OpenVPN",
            ("get_openvpn_instances", "get_openvpn_sessions"),
            (
                "get_wireguard_servers",
                "get_wireguard_peers",
                "get_wireguard_handshakes",
                "apply_wireguard_changes",
            ),
            id="the undo of an OpenVPN push",
        ),
    ],
)
async def test_an_opnsense_undo_touches_only_the_service_its_push_wrote(
    scope: str, reads: tuple[str, ...], skipped: tuple[str, ...]
) -> None:
    """the undo of a WireGuard push applied OpenVPN,
    where an older instance of the tunnel still ran by its mark (every saved OpenVPN
    change into effect). The undo reads, removes and applies its own service only."""
    both = {
        "get_wireguard_handshakes": AsyncMock(
            return_value={
                "rows": [{"type": "interface", "ifname": _wg_name()}],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
        "get_openvpn_sessions": AsyncMock(
            return_value={
                "rows": [_ovpn_row("u1", f"old {MARK}")],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
    }
    adapter = _opnsense_nothing_saved(**both)

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type=scope, made=("u1",))

    assert result.success, result.error
    for name in reads:
        getattr(adapter._api, name).assert_awaited_once()
    for name in skipped:
        getattr(adapter._api, name).assert_not_awaited()


async def test_an_opnsense_teardown_still_removes_every_service() -> None:
    adapter = _opnsense_nothing_saved(
        get_wireguard_handshakes=AsyncMock(
            return_value={
                "rows": [{"type": "interface", "ifname": _wg_name()}],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
        get_openvpn_sessions=AsyncMock(
            return_value={
                "rows": [_ovpn_row("u1", f"old {MARK}")],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, made=("u1",))

    assert result.success, result.error
    adapter._api.apply_wireguard_changes.assert_awaited_once()
    adapter._api.apply_openvpn_changes.assert_awaited_once()


@pytest.mark.parametrize("tunnel_id", ["", "  "])
async def test_an_opnsense_removal_without_a_tunnel_id_reads_nothing(tunnel_id: str) -> None:
    """Every name and description holds the empty string."""
    adapter = _opnsense_with_side()

    result = await adapter.remove_vpn_config("aa:bb", tunnel_id)

    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    adapter._api.get_wireguard_servers.assert_not_awaited()
    adapter._api.get_openvpn_instances.assert_not_awaited()


async def test_an_opnsense_running_state_that_cannot_be_read_says_so() -> None:
    """a failed read gave no "check the gateway"."""
    adapter = _opnsense_nothing_saved(
        get_wireguard_handshakes=AsyncMock(side_effect=httpx.ReadTimeout("slow")),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="wireguard", made=PUSHED)

    assert not result.success
    assert "WireGuard running state: it could not be read" in result.error
    assert "nothing was applied. Check the gateway" in result.error
    assert result.error_code != OUTCOME_UNKNOWN
    adapter._api.apply_wireguard_changes.assert_not_awaited()


async def test_a_pfsense_running_state_that_cannot_be_read_is_no_unknown_write() -> None:
    """a status read that timed out, with nothing
    written, was taken for a write whose outcome is unknown (later pushes held)."""
    adapter = _pfsense_with_side(
        get_wireguard_peers=AsyncMock(return_value=[]),
        get_wireguard_tunnels=AsyncMock(return_value=[]),
        get_wireguard_tunnel_status=AsyncMock(side_effect=httpx.ReadTimeout("slow")),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and result.error_code == "VPN_RUNNING_STATE_UNCLEAR"
    assert "could not be read (ReadTimeout)" in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize(
    ("status", "code"),
    [
        pytest.param(206, 200, id="HTTP 206"),
        pytest.param(200, 206, id="code 206 in an HTTP 200"),
    ],
)
@pytest.mark.parametrize("write", [False, True], ids=["a listing", "a write"])
async def test_a_pfsense_partial_answer_is_not_a_whole_one(
    monkeypatch, write: bool, status: int, code: int
) -> None:
    """a read answered HTTP 206 (part of the answer)
    passed through the client, and a removal could read a side left out as gone.
    (High 2)so did one answered HTTP 200 with the envelope's code 206."""
    import app.adapters.pfsense.client as pf_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(pf_client, "_is_adapter_read_only", lambda: False)
    client = pf_client.PfSenseClient("192.0.2.1", api_key="fixture-key")
    body = {
        "code": code,
        "status": "ok",
        "response_id": "SUCCESS",
        "data": [{"id": 0, "descr": "x"}],
    }
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(status, json=body)),
    )

    if write:
        with pytest.raises(pf_client.PfSenseUnreadableWriteError) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)
        assert outcome_is_unknown(wrote.value)
    else:
        with pytest.raises(pf_client.PfSenseAPIError, match="part of its answer") as read:
            await client.get_wireguard_peer_status(strict=True)
        assert not outcome_is_unknown(read.value)


# ── gate 10, ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        pytest.param({"rows": []}, "without its total", id="no total"),
        pytest.param(
            {"rows": [{"uuid": "w1", "name": "branch"}], "total": 0, "current": 1, "rowCount": -1},
            "more rows (1) than its total (0)",
            id="more rows than its total",
        ),
    ],
)
async def test_an_opnsense_saved_search_that_contradicts_itself_removes_nothing(
    answer: dict[str, Any], why: str
) -> None:
    """a saved search without its total, or with
    more rows than it, was read as every row there is, and a removal could take the
    tunnel for gone."""
    adapter = _opnsense_nothing_saved(get_wireguard_servers=AsyncMock(return_value=answer))

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="wireguard", made=PUSHED)

    assert not result.success and why in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize("scope", ["ipsec", "IPsec", ""])
async def test_an_opnsense_undo_of_a_service_it_never_pushes_is_refused(scope: str) -> None:
    """an undo for another service read nothing,
    removed nothing and reported the tunnel removed."""
    adapter = _opnsense_with_side()

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type=scope)

    assert not result.success and result.error_code == "UNSUPPORTED_VPN_TYPE"
    for read in ("get_wireguard_servers", "get_openvpn_instances", "get_wireguard_handshakes"):
        getattr(adapter._api, read).assert_not_awaited()


def test_a_pfsense_partial_envelope_acknowledges_nothing() -> None:
    from app.adapters.pfsense.client import _acknowledged

    assert _acknowledged({"code": 200, "status": "ok"})
    assert not _acknowledged({"code": 206, "status": "ok"})
    assert not _acknowledged({"code": 202, "status": "ok"})
    # 206.0 is 206; a code that is not a number says
    # nothing.
    assert not _acknowledged({"code": 206.0, "status": "ok"})
    assert not _acknowledged({"code": "partial", "status": "ok"})
    assert not _acknowledged({"code": True, "status": "ok"})
    assert not _acknowledged({"code": 200.5, "status": "ok"})
    assert _acknowledged({"code": 200.0, "status": "ok"})
    assert _acknowledged({"code": "201"})
    # (High 3): a null code is no code of 2xx; ``ok`` alone still is.
    assert not _acknowledged({"code": None, "status": "ok"})
    assert _acknowledged({"status": "ok"})


# ── gate 10, ───────────────────────────────────────────────────────


async def test_an_opnsense_saved_instance_the_push_made_is_removed_whatever_it_says_now() -> None:
    """an OpenVPN instance is the side's by the id its
    push made. A saved one described otherwise since (an operator's edit) is still the
    side: deleted, and OpenVPN applied, never read as someone else's while it runs."""
    adapter = _opnsense_nothing_saved(
        get_openvpn_instances=AsyncMock(
            return_value={
                "rows": [
                    {"uuid": "u-7", "description": "renamed by hand"},
                    {"uuid": SAVED, "description": "remote office"},
                ],
                "total": 2,
                "current": 1,
                "rowCount": -1,
            }
        ),
        delete_openvpn_instance=AsyncMock(),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="openvpn", made=("u-7",))

    assert result.success, result.error
    adapter._api.delete_openvpn_instance.assert_awaited_once()
    assert adapter._api.delete_openvpn_instance.await_args.args == ("u-7",)
    adapter._api.apply_openvpn_changes.assert_awaited_once()


@pytest.mark.parametrize(
    "made", [(), (" ",), (7,)], ids=["no ids", "a blank id", "an id that is not text"]
)
async def test_an_opnsense_removal_without_the_side_s_id_applies_nothing_by_its_mark(
    made: tuple[Any, ...],
) -> None:
    adapter = _opnsense_nothing_saved(
        get_openvpn_sessions=AsyncMock(
            return_value={
                "rows": [_ovpn_row(" ", f"office {MARK}")],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, made=made)  # type: ignore[arg-type]

    # A recorded id that is not one OPNsense writes is refused before any row is read
    # (gate 10); with none, the running row cannot be told apart.
    why = "cannot tell which is the side's" if made else "cannot tell apart"
    assert not result.success and why in result.error
    adapter._api.apply_openvpn_changes.assert_not_awaited()


def _pfsense_answering(monkeypatch, status: int, body: Any) -> Any:
    import app.adapters.pfsense.client as pf_client

    monkeypatch.setattr(pf_client, "_is_adapter_read_only", lambda: False)
    client = pf_client.PfSenseClient("192.0.2.1", api_key="fixture-key")
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(status, json=body)),
    )
    return client


_UNCLEAR_ENVELOPES = [
    pytest.param({"status": "error", "code": 206, "message": "x"}, id="an error status, code 206"),
    pytest.param({"status": "ok", "code": 206.0, "data": []}, id="code 206.0"),
    pytest.param({"status": "ok", "code": 202.0, "data": []}, id="code 202.0"),
    pytest.param({"status": "error", "code": 200, "message": "x"}, id="an error status, code 200"),
    pytest.param({"status": "ok", "code": 404, "data": []}, id="an ok status, code 404"),
    pytest.param({"status": "ok", "code": "partial", "data": []}, id="a code that is text"),
    pytest.param({"status": "ok", "code": 200.5, "data": []}, id="a code with a fraction"),
    pytest.param({"status": "ok", "code": True, "data": []}, id="a code of true"),
    # a null code is a code that says nothing, and
    # an informational or a redirect code is neither done nor refused.
    pytest.param({"status": "ok", "code": None, "data": []}, id="a null code"),
    pytest.param({"status": "ok", "code": 102, "data": []}, id="ok, code 102"),
    pytest.param({"status": "ok", "code": 302, "data": []}, id="ok, code 302"),
    pytest.param({"status": "ok", "code": 0, "data": []}, id="ok, code 0"),
    # the status read as the error branch reads it,
    # and a verdict other than ok or error is no acknowledgement, whatever the code.
    pytest.param({"status": " error ", "code": 200, "message": "x"}, id="a spaced error, 200"),
    pytest.param({"status": " ok ", "code": 400, "data": []}, id="a spaced ok, code 400"),
    pytest.param({"status": "pending", "code": 200, "data": []}, id="pending, code 200"),
    pytest.param({"status": "", "code": 200, "data": []}, id="a blank status, code 200"),
    pytest.param({"status": None, "code": 200, "data": []}, id="a null status, code 200"),
    pytest.param({"status": 7, "code": 200, "data": []}, id="a status that is a number"),
    pytest.param({"status": "bad request", "code": 400}, id="a refusal under HTTP 200"),
]


@pytest.mark.parametrize("body", _UNCLEAR_ENVELOPES)
async def test_a_pfsense_write_answered_with_an_unclear_envelope_may_have_been_made(
    monkeypatch, body
) -> None:
    """``{"status":"error",
    "code":206}`` took the older error branch and was counted refused (a group then
    undid its other members after a write pfSense may have made in part); ``206.0``
    lost its code and acknowledged the write. Neither is a refusal or an
    acknowledgement: the write's outcome is unknown, in the ledger too."""
    import app.adapters.pfsense.client as pf_client
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, 200, body)

    with counting_device_writes() as ledger:
        with pytest.raises(pf_client.PfSenseUnreadableWriteError) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)

    assert outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


@pytest.mark.parametrize(
    "body",
    [
        *_UNCLEAR_ENVELOPES,
        pytest.param({"status": "ok", "code": 202, "data": []}, id="code 202"),
    ],
)
async def test_a_pfsense_listing_answered_with_an_unclear_envelope_is_not_read(
    monkeypatch, body
) -> None:
    """The same answers to a read, and an accepted, unfinished one (code 202): not every
    row there is, so a removal reads nothing from them."""
    import app.adapters.pfsense.client as pf_client
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, 200, body)

    with pytest.raises(pf_client.PfSenseAPIError) as read:
        await client.get_wireguard_peer_status(strict=True)

    assert not outcome_is_unknown(read.value)


@pytest.mark.parametrize(
    ("body", "counted"),
    [
        pytest.param({"status": "error", "message": "no such peer"}, "refused", id="error"),
        pytest.param(
            {"status": "error", "code": 400, "message": "bad"}, "refused", id="error, code 400"
        ),
        pytest.param({"status": "error", "code": "400"}, "refused", id="error, code '400'"),
        pytest.param({"code": 404.0, "message": "gone"}, "refused", id="code 404.0, no status"),
        pytest.param({"status": "error", "code": 500}, "lost", id="error, code 500"),
        pytest.param({"status": "ok", "code": 200.0, "data": {}}, "accepted", id="ok, code 200.0"),
    ],
)
async def test_a_pfsense_envelope_that_agrees_with_itself_is_read_as_it_says(
    monkeypatch, body, counted
) -> None:
    from app.adapters.apply_context import counting_device_writes
    from app.adapters.exceptions import AdapterError

    client = _pfsense_answering(monkeypatch, 200, body)

    with counting_device_writes() as ledger:
        try:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)
        except AdapterError:
            pass

    assert {"accepted": ledger.accepted, "refused": ledger.refused, "lost": ledger.lost}[
        counted
    ] == 1 and ledger.accepted + ledger.refused + ledger.lost == 1


async def test_a_pfsense_listing_answered_http_202_is_not_read(monkeypatch) -> None:
    """an accepted, unfinished listing with a
    plausible empty body passed, and a removal could read a side as gone."""
    import app.adapters.pfsense.client as pf_client

    client = _pfsense_answering(monkeypatch, 202, {"status": "ok", "code": 200, "data": []})

    with pytest.raises(pf_client.PfSenseAPIError, match="HTTP 202"):
        await client.get_wireguard_peer_status(strict=True)


async def test_an_opnsense_listing_answered_http_202_is_not_read(monkeypatch) -> None:
    import app.adapters.opnsense.client as opn_client
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client.max_retries = 1
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                202, json={"rows": [], "total": 0, "current": 1, "rowCount": -1}
            )
        ),
    )

    with pytest.raises(opn_client.OPNsenseAPIError, match="HTTP 202") as read:
        await client._request("GET", "/api/wireguard/service/show")

    assert not outcome_is_unknown(read.value)


async def test_a_routeros_list_answered_http_202_is_not_read(monkeypatch) -> None:
    import app.adapters.mikrotik.client as mt_client
    from app.adapters.exceptions import AdapterError
    from app.services.adapter_staging import outcome_is_unknown

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(202, json=[])),
    )

    with pytest.raises(AdapterError, match="HTTP 202") as read:
        await client._request("GET", "/interface/wireguard")

    assert not outcome_is_unknown(read.value)


# ── gate 10, ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"status": "ok", "code": 202, "message": "x"}, id="ok, code 202"),
        pytest.param({"status": "OK", "code": 400, "message": "x"}, id="an ok status"),
        pytest.param({"status": "bad request", "code": 200}, id="code 200"),
        pytest.param({"status": "bad request", "code": 500}, id="code 500"),
        pytest.param({"status": "bad request", "code": None}, id="a null code"),
        pytest.param({"status": "bad request", "code": "x"}, id="a code that is text"),
    ],
)
async def test_a_pfsense_refusal_whose_envelope_says_otherwise_may_have_been_made(
    monkeypatch, body
) -> None:
    """an HTTP 400 carrying ``{"status":"ok",
    "code":202}`` was read as a refusal. The envelope repeats the HTTP status; one that
    says otherwise leaves the write's outcome unknown (a read so answered is an error)."""
    import app.adapters.pfsense.client as pf_client
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, 400, body)

    with counting_device_writes() as ledger:
        with pytest.raises(pf_client.PfSenseUnreadableWriteError) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)
    with pytest.raises(pf_client.PfSenseAPIError) as read:
        await client.get_wireguard_peer_status(strict=True)

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)
    assert not outcome_is_unknown(read.value)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(400, {"status": "bad request", "code": 400, "message": "x"}, id="400"),
        pytest.param(404, {"status": "not found", "code": 404.0}, id="404.0"),
        pytest.param(409, {"status": "error", "code": "409"}, id="an error status, '409'"),
        pytest.param(400, {"message": "no envelope"}, id="a message alone"),
        pytest.param(422, {"status": "error"}, id="an error status, no code"),
    ],
)
async def test_a_pfsense_refusal_that_agrees_with_its_envelope_is_one(
    monkeypatch, status, body
) -> None:
    import app.adapters.pfsense.client as pf_client
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, status, body)

    with counting_device_writes() as ledger:
        with pytest.raises(pf_client.PfSenseAPIError) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)

    assert not outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 1, 0)


_ADD_NOT_SAVED = [
    pytest.param({"result": "pending", "uuid": "u1"}, id="pending"),
    pytest.param({"result": "ok", "uuid": "u1"}, id="ok"),
    pytest.param({"result": None, "uuid": "u1"}, id="a null verdict"),
    pytest.param({"uuid": "u1"}, id="no verdict"),
    pytest.param({"result": "not saved", "uuid": "u1"}, id="a verdict naming saved"),
    pytest.param({"result": ["saved"], "uuid": "u1"}, id="a verdict in a list"),
]


@pytest.mark.parametrize("add_answer", _ADD_NOT_SAVED)
async def test_an_opnsense_add_whose_verdict_is_not_saved_may_have_landed(
    monkeypatch, add_answer
) -> None:
    """an add answered with an id and a verdict other
    than ``saved`` was taken as made, and the id then named the side for its removal.
    It does not say the item was saved: the push is unsettled, nothing follows it."""
    from app.services.adapter_staging import outcome_is_unknown

    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, add_answer, sent)

    with pytest.raises(Exception) as made:
        await adapter._api.add_wireguard_server({"name": "wg"}, force=True)
    assert outcome_is_unknown(made.value) and "may have been made" in str(made.value)

    sent.clear()
    result = await _push(adapter)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert not any(p.endswith("/addClient") or "reconfigure" in p for p in sent)


def _opnsense_openvpn_answering(
    monkeypatch: Any, add_answer: Any, apply_answer: Any, sent: list[str]
) -> OPNsenseAdapter:
    import app.adapters.opnsense.client as opn_client

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        if request.url.path.endswith("/instances/add"):
            return httpx.Response(200, json=add_answer)
        return httpx.Response(200, json=apply_answer)

    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )
    return adapter


@pytest.mark.parametrize("add_answer", _ADD_NOT_SAVED)
async def test_an_opnsense_openvpn_add_not_saved_gives_no_id(monkeypatch, add_answer) -> None:
    """The OpenVPN push: an add whose verdict is not ``saved`` is no instance FreeSDN
    made; nothing is applied and no id leaves the push to name the side later."""
    sent: list[str] = []
    adapter = _opnsense_openvpn_answering(monkeypatch, add_answer, {"result": "ok"}, sent)

    result = await adapter.push_vpn_config(
        "aa:bb", {"vpn_type": "openvpn", "tunnel_id": TUNNEL, "instance": {"role": "server"}}
    )

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert not result.data
    assert not any("reconfigure" in p for p in sent)


@pytest.mark.parametrize("verdict", ["saved", " Saved "])
async def test_an_opnsense_openvpn_add_saved_whose_apply_failed_names_what_it_made(
    monkeypatch, verdict
) -> None:
    """The instance OPNsense saved, its apply refused: the push's outcome is unknown and
    its answer carries the id of the instance it made (staging keeps it)."""
    sent: list[str] = []
    adapter = _opnsense_openvpn_answering(
        monkeypatch, {"result": verdict, "uuid": "u-made"}, {"result": "failed"}, sent
    )

    result = await adapter.push_vpn_config(
        "aa:bb", {"vpn_type": "openvpn", "tunnel_id": TUNNEL, "instance": {"role": "server"}}
    )

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert result.data["uuid"] == "u-made"
    assert any("reconfigure" in p for p in sent)


# ── gate 10, ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "uuid",
    [" u1 ", "u1 ", "  ", "", 7, None],
    ids=["spaced", "a trailing space", "blank", "empty", "a number", "null"],
)
async def test_an_opnsense_openvpn_instance_saved_without_a_clean_id_is_not_applied(
    uuid,
) -> None:
    """the saved listing's id was compared as it came
    (``" u1 "``), the running one's stripped (``u1``): the side's saved instance was
    missed, its running one recognised by the id its push made, and OpenVPN applied
    with the instance still saved; the removal said done. A saved row whose id is not
    a clean name is one the removal cannot tell: nothing is deleted or applied."""
    adapter = _opnsense_with_side(
        get_openvpn_instances=AsyncMock(
            return_value={
                "rows": [{"uuid": uuid, "description": "edited by hand"}],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
        get_openvpn_sessions=AsyncMock(
            return_value={
                "rows": [_ovpn_row("u1", "edited by hand")],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
        delete_openvpn_instance=AsyncMock(),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, "openvpn", made=("u1",))

    assert not result.success
    adapter._api.delete_openvpn_instance.assert_not_awaited()
    adapter._api.apply_openvpn_changes.assert_not_awaited()


async def test_an_opnsense_openvpn_instance_saved_by_the_id_its_push_made_is_removed() -> None:
    """The same removal with the saved id as OPNsense writes it: the instance is
    deleted, and OpenVPN applied."""
    adapter = _opnsense_with_side(
        get_openvpn_instances=AsyncMock(
            return_value={
                "rows": [{"uuid": "u1", "description": "edited by hand"}],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
        get_openvpn_sessions=AsyncMock(
            return_value={
                "rows": [_ovpn_row("u1", "edited by hand")],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
        delete_openvpn_instance=AsyncMock(),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, "openvpn", made=("u1",))

    assert result.success, result.error
    adapter._api.delete_openvpn_instance.assert_awaited_once()
    assert adapter._api.delete_openvpn_instance.await_args.args[0] == "u1"
    adapter._api.apply_openvpn_changes.assert_awaited_once()


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"status": "ok", "code": 200, "data": {}}, id="ok, code 200"),
        pytest.param({"status": " OK ", "code": 401}, id="a spaced ok status"),
        pytest.param({"status": "unauthorized", "code": 200}, id="code 200"),
        pytest.param({"status": "unauthorized", "code": None}, id="a null code"),
    ],
)
async def test_a_pfsense_401_whose_envelope_says_otherwise_may_have_been_made(
    monkeypatch, body
) -> None:
    """an HTTP 401 was taken for a refusal before its
    envelope was read, so ``{"status":"ok","code":200}`` under it counted refused (the
    same under an HTTP 400 was unknown), and a group undid its first side. A write so
    answered may have been made; a read so answered is still an authentication
    error."""
    import app.adapters.pfsense.client as pf_client
    from app.adapters.apply_context import counting_device_writes
    from app.adapters.exceptions import AdapterAuthenticationError
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, 401, body)

    with counting_device_writes() as ledger:
        with pytest.raises(pf_client.PfSenseUnreadableWriteError) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)
    with pytest.raises(AdapterAuthenticationError):
        await client.get_wireguard_peer_status(strict=True)

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"status": "unauthorized", "code": 401, "message": "x"}, id="as pfREST"),
        pytest.param({"message": "Authentication failed"}, id="a message alone"),
        pytest.param({"status": "unauthorized", "code": "401"}, id="code '401'"),
    ],
)
async def test_a_pfsense_401_that_agrees_with_its_envelope_is_an_authentication_error(
    monkeypatch, body
) -> None:
    from app.adapters.apply_context import counting_device_writes
    from app.adapters.exceptions import AdapterAuthenticationError
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, 401, body)

    with counting_device_writes() as ledger:
        with pytest.raises(AdapterAuthenticationError) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)

    assert not outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.lost) == (0, 0)


@pytest.mark.parametrize(
    "status", [" OK ", "ok", "Ok\n"], ids=["spaced", "plain", "a newline after"]
)
async def test_a_pfsense_write_acknowledged_with_a_spaced_ok_is_made(monkeypatch, status) -> None:
    """The status is read without spaces around it on the way in, as the error branch
    reads it: an `ok` so written is still an acknowledgement, not an unclear answer."""
    from app.adapters.apply_context import counting_device_writes

    client = _pfsense_answering(monkeypatch, 200, {"status": status, "code": 200, "data": {}})

    with counting_device_writes() as ledger:
        await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)

    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 0, 0)


def test_a_pfsense_status_is_read_without_spaces_around_it() -> None:
    from app.adapters.pfsense.client import _acknowledged

    assert _acknowledged({"status": " OK ", "code": 200})
    assert _acknowledged({"status": " ok "})
    assert not _acknowledged({"status": " error "})


# ── gate 10, ──────────────────────────────────────


@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        pytest.param({"result": "ok"}, "applied", id="26.7 result ok"),
        pytest.param({"status": " OK "}, "applied", id="status ok, spaced"),
        pytest.param({"result": "ok", "status": "ok"}, "applied", id="both ok"),
        pytest.param({"result": "ok", "status": "failed"}, "unknown", id="ok, then failed"),
        pytest.param({"result": False, "status": "ok"}, "unknown", id="false, then ok"),
        pytest.param({"result": "failed", "status": "ok"}, "unknown", id="failed, then ok"),
        pytest.param({"result": "failed"}, "refused", id="failed"),
        pytest.param({"result": "failed", "status": "error"}, "refused", id="both refuse"),
        pytest.param({}, "refused", id="no verdict"),
        pytest.param(["ok"], "refused", id="not an object"),
    ],
)
def test_an_opnsense_apply_is_confirmed_only_by_every_verdict_it_gives(answer, outcome) -> None:
    """``{"result": "ok", "status": "failed"}``
    confirmed an apply, and ``{"result": false, "status": "ok"}`` passed through."""
    from app.adapters.opnsense.client import (
        OPNsenseAPIError,
        OPNsenseUnsettledWriteError,
        _applied,
    )

    if outcome == "applied":
        assert _applied("WireGuard", answer) is answer
    elif outcome == "unknown":
        with pytest.raises(OPNsenseUnsettledWriteError):
            _applied("WireGuard", answer)
    else:
        with pytest.raises(OPNsenseAPIError) as raised:
            _applied("WireGuard", answer)
        assert not isinstance(raised.value, OPNsenseUnsettledWriteError)


# ── gate 10, ───────────────────────────────────────────────────────


def _opnsense_client_answering(monkeypatch, status: int, body: Any) -> Any:
    import app.adapters.opnsense.client as opn_client

    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    client = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")._api
    client.max_retries = 1
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(status, json=body)),
    )
    return client


async def _opnsense_write_counted(client: Any) -> tuple[tuple[int, int, int], BaseException]:
    from app.adapters.apply_context import counting_device_writes

    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as raised:
            await client._request("POST", "/api/openvpn/instances/add", data={}, force=True)
    return (ledger.accepted, ledger.refused, ledger.lost), raised.value


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(400, {"result": "saved", "uuid": "u1"}, id="400, saved with its id"),
        pytest.param(400, {"result": "deleted"}, id="400, deleted"),
        pytest.param(403, {"status": "ok"}, id="403, status ok"),
        pytest.param(401, {"result": "saved"}, id="401, saved"),
        pytest.param(404, {"uuid": "u2"}, id="404 naming an id"),
        pytest.param(400, {"status": 200}, id="400, status 200"),
        pytest.param(409, {"result": True}, id="409, a result of true"),
        pytest.param(
            500,
            {"errorTitle": "Error", "errorMessage": "x", "result": "saved", "uuid": "u3"},
            id="500, its own refusal and an id",
        ),
    ],
)
async def test_an_opnsense_http_refusal_whose_body_says_otherwise_may_have_been_made(
    monkeypatch, status, body
) -> None:
    """an HTTP 400 carrying ``{"result": "saved",
    "uuid": "u1"}`` was a refusal, and a group undid its other members for it. A write
    refused by its status in a body that says otherwise may have been made."""
    from app.services.adapter_staging import outcome_is_unknown

    counted, raised = await _opnsense_write_counted(
        _opnsense_client_answering(monkeypatch, status, body)
    )

    assert counted == (0, 0, 1)
    assert outcome_is_unknown(raised) and "may have been made" in str(raised)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(400, {"result": "failed", "validations": {"a": "b"}}, id="400, failed"),
        pytest.param(401, {"status": 401, "message": "Authentication Failed"}, id="401"),
        pytest.param(403, {"status": 403, "message": "Forbidden"}, id="403"),
        pytest.param(400, {"message": "Invalid JSON syntax"}, id="400, a message alone"),
        pytest.param(400, {"status": "400"}, id="400, its status in text"),
        pytest.param(404, ["not", "an", "object"], id="404, a list"),
        pytest.param(500, {"errorTitle": "Error", "errorMessage": "in use"}, id="500, its own"),
    ],
)
async def test_an_opnsense_http_refusal_whose_body_agrees_is_a_refusal(
    monkeypatch, status, body
) -> None:
    from app.services.adapter_staging import outcome_is_unknown

    counted, raised = await _opnsense_write_counted(
        _opnsense_client_answering(monkeypatch, status, body)
    )

    assert counted == (0, 1, 0)
    assert not outcome_is_unknown(raised)


async def test_an_opnsense_read_refused_by_http_stays_refused_whatever_its_body_says(
    monkeypatch,
) -> None:
    from app.adapters.opnsense.client import OPNsenseAPIError
    from app.services.adapter_staging import outcome_is_unknown

    client = _opnsense_client_answering(monkeypatch, 400, {"result": "saved", "uuid": "u1"})
    with pytest.raises(OPNsenseAPIError) as read:
        await client._request("GET", "/api/openvpn/instances/search")

    assert not outcome_is_unknown(read.value)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(401, {"status": "pending", "code": 401}, id="401, pending"),
        pytest.param(400, {"status": "saved", "code": 400}, id="400, saved"),
        pytest.param(403, {"status": None, "code": 403}, id="403, a null status"),
        pytest.param(404, {"status": 7, "code": 404}, id="404, a status that is a number"),
    ],
)
async def test_a_pfsense_refusal_whose_status_is_no_error_may_have_been_made(
    monkeypatch, status, body
) -> None:
    """``{"status":"pending","code":401}`` under an HTTP
    401 agreed with its code and was read as a refusal. A status that is no error under
    an error status says otherwise: the write may have been made."""
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, status, body)

    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(400, {"status": "bad request", "code": 400, "message": "x"}, id="400"),
        pytest.param(404, {"status": "not found", "code": 404, "message": "x"}, id="404"),
        pytest.param(409, {"status": "conflict", "code": 409}, id="409"),
        pytest.param(422, {"status": "Unprocessable Content", "code": 422}, id="422"),
        pytest.param(400, {"status": " error ", "code": 400}, id="400, error"),
        pytest.param(400, {"message": "x"}, id="400, no status"),
    ],
)
async def test_a_pfsense_refusal_whose_status_is_an_error_is_a_refusal(
    monkeypatch, status, body
) -> None:
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, status, body)

    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)

    assert not outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 1, 0)


# ── gate 10, ──────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"result": "failed", "status": "ok"}, id="failed, status ok"),
        pytest.param({"result": "saved", "uuid": "u1", "status": "failed"}, id="saved, failed"),
        pytest.param({"result": "deleted", "status": "failed"}, id="deleted, status failed"),
        pytest.param({"result": "not found", "uuid": "u1"}, id="not found, with an id"),
        pytest.param({"result": "failed", "uuid": "u1"}, id="failed, with an id"),
    ],
)
async def test_an_opnsense_write_answered_both_refused_and_done_may_have_been_made(
    monkeypatch, body
) -> None:
    """the parser refused ``{"result": "failed",
    "status": "ok"}`` before the apply check could read its status, and an add or a
    delete answered with a contradictory status was done. A write answered so may have
    been made."""
    from app.services.adapter_staging import outcome_is_unknown

    counted, raised = await _opnsense_write_counted(
        _opnsense_client_answering(monkeypatch, 200, body)
    )

    assert counted == (0, 0, 1)
    assert outcome_is_unknown(raised) and "disagree" in str(raised)


@pytest.mark.parametrize(
    ("call", "body"),
    [
        pytest.param(
            "add", {"result": "saved", "uuid": "u1", "status": "pending"}, id="add, pending"
        ),
        pytest.param("add", {"result": "saved", "uuid": "u1", "status": 0}, id="add, status 0"),
        pytest.param("delete", {"result": "deleted", "status": "pending"}, id="delete, pending"),
    ],
)
async def test_an_opnsense_add_or_delete_whose_status_says_otherwise_is_not_done(
    monkeypatch, call, body
) -> None:
    from app.adapters.opnsense.client import OPNsenseUnsettledWriteError

    client = _opnsense_client_answering(monkeypatch, 200, body)
    with pytest.raises(OPNsenseUnsettledWriteError, match="may have been made"):
        if call == "add":
            await client.add_openvpn_instance({}, force=True)
        else:
            await client.delete_openvpn_instance("u1", force=True)


@pytest.mark.parametrize(
    ("call", "body"),
    [
        pytest.param("add", {"result": "saved", "uuid": "u1"}, id="add"),
        pytest.param("add", {"result": "saved", "uuid": "u1", "status": "ok"}, id="add, ok"),
        pytest.param("delete", {"result": "deleted"}, id="delete"),
        pytest.param("delete", {"result": "deleted", "status": "ok"}, id="delete, ok"),
        pytest.param("delete", {"result": "deleted", "status": None}, id="delete, null status"),
    ],
)
async def test_an_opnsense_add_or_delete_whose_verdicts_agree_is_done(
    monkeypatch, call, body
) -> None:
    client = _opnsense_client_answering(monkeypatch, 200, body)
    if call == "add":
        assert await client.add_openvpn_instance({}, force=True) == body
    else:
        assert await client.delete_openvpn_instance("u1", force=True) == body


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(200, {"result": "failed", "status": "failed"}, id="200, failed twice"),
        pytest.param(200, {"result": "failed", "validations": {"a": "b"}}, id="200, failed"),
        pytest.param(404, {"result": "not found"}, id="404, not found"),
        pytest.param(404, {"status": "Not Found"}, id="404, status not found"),
    ],
)
async def test_an_opnsense_refusal_in_every_verdict_is_a_refusal(monkeypatch, status, body) -> None:
    """OPNsense's own ``not found`` under a 404 was read
    as a body that says otherwise."""
    from app.services.adapter_staging import outcome_is_unknown

    counted, raised = await _opnsense_write_counted(
        _opnsense_client_answering(monkeypatch, status, body)
    )

    assert counted == (0, 1, 0)
    assert not outcome_is_unknown(raised)


@pytest.mark.parametrize(
    ("listing", "why"),
    [
        pytest.param(
            {"rows": [], "total": 0, "rowCount": 0, "current": 2},
            "another page than the first",
            id="page 2",
        ),
        pytest.param({"rows": [], "total": 0, "rowCount": 0}, "another page", id="no page"),
        pytest.param(
            {"rows": [], "total": 0, "current": True, "rowCount": 0}, "another page", id="page true"
        ),
        pytest.param({"rows": [], "total": 0, "current": 1}, "page size", id="no page size"),
        pytest.param(
            {"rows": [{"uuid": "w1", "name": "x"}], "total": 1, "current": 1, "rowCount": 0},
            "page size",
            id="a page smaller than its rows",
        ),
        pytest.param(
            {"rows": [], "total": 0, "current": 1, "rowCount": 0, "status": "failed"},
            "status 'failed'",
            id="status failed",
        ),
        pytest.param(
            {"rows": [], "total": 0, "current": 1, "rowCount": 0, "result": "error"},
            "result 'error'",
            id="result error",
        ),
        pytest.param(
            {
                "rows": [{"uuid": "w1", "name": "a"}, {"uuid": "w1", "name": "b"}],
                "total": 2,
                "current": 1,
                "rowCount": 2,
            },
            "one uuid twice",
            id="one uuid twice",
        ),
    ],
)
async def test_an_opnsense_saved_search_that_is_not_its_first_whole_page_removes_nothing(
    listing: Any, why: str
) -> None:
    """``{"rows": [], "total": 0, "rowCount": 0,
    "current": 2}`` read as no WireGuard instance left, and so did a listing saying
    ``status: failed`` or naming one uuid twice. The inventory reads check the page; a
    removal now does too."""
    adapter = _opnsense_nothing_saved(get_wireguard_servers=AsyncMock(return_value=listing))

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="wireguard", made=PUSHED)

    assert not result.success and why in result.error
    adapter._api.delete_wireguard_server.assert_not_awaited()
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize(
    "listing",
    [
        pytest.param({"rows": [], "total": 0, "current": 1, "rowCount": 0}, id="as recorded"),
        pytest.param({"rows": [], "total": 0, "current": 1, "rowCount": -1}, id="unpaged"),
        pytest.param(
            {"rows": [], "total": "0", "current": 1, "rowCount": 7, "status": "ok"}, id="status ok"
        ),
    ],
)
async def test_an_opnsense_first_whole_page_is_read(listing: Any) -> None:
    from app.adapters.opnsense.adapter import _listing_gap

    assert _listing_gap(listing, "listing") is None


@pytest.mark.parametrize("box", ["pfsense", "opnsense"])
async def test_a_replacement_whose_earlier_side_went_in_part_applies_nothing(box: str) -> None:
    """the earlier side's peer was deleted and its
    instance delete refused; the push then sent the apply, which put that half removal in
    effect. Nothing is applied: all of the earlier side may still be running."""
    if box == "pfsense":
        adapter: Any = _pfsense()

        async def _part(_name: str, _force: bool, removed: list[str]) -> None:
            removed.append("wg_peer:old")
            raise _refused()

        adapter._remove_wireguard_side = AsyncMock(side_effect=_part)
    else:
        adapter = _opnsense()

        async def _part_link(_name: str, removed: list[str]) -> None:
            removed.append("wg_peer:old")
            raise _refused()

        adapter._remove_wireguard_link = AsyncMock(side_effect=_part_link)

    result = await _push(adapter)

    assert result.error_code == OUTCOME_UNKNOWN
    assert "part of the side pushed before for this tunnel was removed (wg_peer:old)" in (
        result.error
    )
    assert "nothing was applied, so all of it may still be running" in result.error
    adapter._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(400, {"status": "server error", "code": 400}, id="400, server error"),
        pytest.param(404, {"status": "Gateway Timeout", "code": 404}, id="404, gateway timeout"),
        pytest.param(409, {"status": "internal server error"}, id="409, internal server error"),
        pytest.param(401, {"status": "service unavailable", "code": 401}, id="401, unavailable"),
    ],
)
async def test_a_pfsense_refusal_whose_status_is_a_server_error_may_have_been_made(
    monkeypatch, status, body
) -> None:
    """a 4xx whose status was a server error's reason
    was read as a refusal. A server error may come after the write was made."""
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _pfsense_answering(monkeypatch, status, body)

    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as wrote:
            await client.delete("/vpn/wireguard/peer", params={"id": 0}, force=True)

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


def _routeros_client_answering(monkeypatch, status: int, body: Any) -> Any:
    import app.adapters.mikrotik.client as mt_client

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(lambda _r: httpx.Response(status, json=body)),
    )
    client.close = AsyncMock()  # type: ignore[method-assign]
    return client


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(400, {".id": "*1", "name": "w"}, id="400, the row it made"),
        pytest.param(404, {"ret": "*2"}, id="404, a command's ret"),
        pytest.param(409, [{".id": "*1"}], id="409, a list"),
        pytest.param(400, {"error": 200, "message": "OK"}, id="400, error 200"),
        pytest.param(400, {"error": "400", "message": "Bad Request"}, id="400, error as text"),
        pytest.param(401, {".id": "*1", "name": "w"}, id="401, the row it made"),
        pytest.param(401, {"error": 400, "message": "Bad Request"}, id="401, error 400"),
    ],
)
async def test_a_routeros_refusal_whose_body_says_otherwise_may_have_been_made(
    monkeypatch, status, body
) -> None:
    """a 4xx whose body was the row RouterOS makes,
    or a command's ``ret``, was a refusal, and a 401 was one before its body was read.
    A write so answered may have been made."""
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _routeros_client_answering(monkeypatch, status, body)

    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as wrote:
            await client._request("PUT", "/interface/wireguard", data={"name": "w"}, force=True)

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        pytest.param(
            400, {"error": 400, "message": "Bad Request", "detail": "no such item"}, id="400"
        ),
        pytest.param(404, {"error": 404, "message": "Not Found"}, id="404"),
        pytest.param(401, {"error": 401, "message": "Unauthorized"}, id="401"),
        pytest.param(400, {"message": "Bad Request"}, id="400, no error code"),
    ],
)
async def test_a_routeros_refusal_whose_body_agrees_is_a_refusal(monkeypatch, status, body) -> None:
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _routeros_client_answering(monkeypatch, status, body)

    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as wrote:
            await client._request("PUT", "/interface/wireguard", data={"name": "w"}, force=True)

    assert not outcome_is_unknown(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 1, 0)


async def test_a_routeros_read_refused_as_unauthenticated_stays_an_authentication_error(
    monkeypatch,
) -> None:
    from app.adapters.exceptions import AdapterAuthenticationError

    client = _routeros_client_answering(monkeypatch, 401, {".id": "*1"})

    with pytest.raises(AdapterAuthenticationError):
        await client._request("GET", "/interface/wireguard")


# ── gate 10, ──────────────────────────────────────


@pytest.mark.parametrize(
    ("call", "body"),
    [
        pytest.param(
            "add_openvpn_instance",
            {"result": "saved", "uuid": "u1", "status": "deleted"},
            id="openvpn add, status deleted",
        ),
        pytest.param(
            "delete_openvpn_instance",
            {"result": "deleted", "status": "saved"},
            id="openvpn delete, status saved",
        ),
        pytest.param(
            "delete_wireguard_server",
            {"result": "deleted", "status": "saved"},
            id="wireguard server delete, status saved",
        ),
        pytest.param(
            "delete_wireguard_peer",
            {"result": "deleted", "status": "saved"},
            id="wireguard peer delete, status saved",
        ),
    ],
)
async def test_each_opnsense_write_whose_status_names_another_write_is_not_done(
    monkeypatch, call, body
) -> None:
    """every success word was taken for every write,
    so an add answered ``status: deleted`` and a delete answered ``status: saved`` were
    done. Each write method, through the device-write ledger."""
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _opnsense_client_answering(monkeypatch, 200, body)
    method = getattr(client, call)
    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as wrote:
            if call.startswith("add_"):
                await method({}, force=True)
            else:
                await method("u1", force=True)

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    # Answered: the box was reached (the request is counted as answered), and the
    # method's error says what it did is unknown.
    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 0, 0)


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"result": "failed", "status": "pending"}, id="failed, pending"),
        pytest.param({"result": "not found", "status": "queued"}, id="not found, queued"),
        pytest.param({"status": "failed", "result": 0}, id="status failed, result 0"),
    ],
)
async def test_an_opnsense_refusal_beside_an_unsettled_verdict_may_have_been_made(
    monkeypatch, body
) -> None:
    """A refusal is one only when every verdict refuses: ``{"result": "failed",
    "status": "pending"}`` was a refusal, and a group undid its other members."""
    from app.services.adapter_staging import outcome_is_unknown

    counted, raised = await _opnsense_write_counted(
        _opnsense_client_answering(monkeypatch, 200, body)
    )

    assert counted == (0, 0, 1)
    assert outcome_is_unknown(raised) and "disagree" in str(raised)


def _opnsense_two_instances(**api: Any) -> OPNsenseAdapter:
    """A box whose OpenVPN instances are two of this tunnel's."""
    adapter = _opnsense_with_side(**api)
    adapter._api.get_wireguard_servers = AsyncMock(
        return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
    )
    adapter._api.get_wireguard_peers = AsyncMock(
        return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
    )
    adapter._api.get_openvpn_instances = AsyncMock(
        return_value={
            "rows": [
                {"uuid": "o1", "description": f"one [FreeSDN tunnel {TUNNEL}]"},
                {"uuid": "o2", "description": f"two [FreeSDN tunnel {TUNNEL}]"},
            ],
            "total": 2,
            "current": 1,
            "rowCount": -1,
        }
    )
    return adapter


@pytest.mark.parametrize(
    ("adapter", "apply"),
    [
        pytest.param(
            lambda: _opnsense_with_side(delete_wireguard_peer=AsyncMock(side_effect=_refused())),
            "apply_wireguard_changes",
            id="wireguard server gone, peer refused",
        ),
        pytest.param(
            lambda: _opnsense_with_side(delete_wireguard_peer=AsyncMock(side_effect=_lost())),
            "apply_wireguard_changes",
            id="wireguard server gone, peer lost",
        ),
        pytest.param(
            lambda: _opnsense_two_instances(
                delete_openvpn_instance=AsyncMock(side_effect=[None, _refused()])
            ),
            "apply_openvpn_changes",
            id="openvpn one of two refused",
        ),
    ],
)
async def test_an_opnsense_side_removed_in_part_is_not_applied(adapter, apply) -> None:
    """a WireGuard server deleted and its peer's
    delete refused or lost, the service was applied (the half-removed side went live)
    before the removal said it was unsettled; so was OpenVPN with one of two instances
    deleted. The removal is unsettled, and the running side is left as it was."""
    box = adapter()
    result = await box.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    getattr(box._api, apply).assert_not_awaited()


@pytest.mark.parametrize(
    ("status", "method", "path", "body"),
    [
        pytest.param(
            200,
            "POST",
            "/interface/wireguard/peers/remove",
            {"error": 400, "message": "Bad Request", "detail": "no such item"},
            id="removal, 200 with an error body",
        ),
        pytest.param(
            201,
            "PUT",
            "/interface/wireguard",
            {".id": "*1", "name": "w", "error": 400},
            id="add, the row and an error",
        ),
        pytest.param(
            200,
            "PATCH",
            "/interface/wireguard/*1",
            {"error": "500", "message": "x"},
            id="update, error as text",
        ),
    ],
)
async def test_a_routeros_write_answered_done_with_an_error_body_may_have_been_made(
    monkeypatch, status, method, path, body
) -> None:
    """RouterOS's error body under a 2xx returned as
    done, and a removal so answered was recorded as removed. RouterOS refuses in a 4xx
    (every refusal the lab router answered): a write so answered may have been made."""
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _routeros_client_answering(monkeypatch, status, body)

    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as wrote:
            await client._request(method, path, data={"numbers": "*1"}, force=True)

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


@pytest.mark.parametrize(
    ("status", "method", "path", "body"),
    [
        pytest.param(200, "POST", "/interface/wireguard/remove", [], id="removal, an empty list"),
        pytest.param(201, "PUT", "/interface/wireguard", {".id": "*1", "name": "w"}, id="add row"),
        pytest.param(200, "POST", "/interface/wireguard/set", [], id="update, an empty list"),
    ],
)
async def test_a_routeros_removal_answered_with_an_empty_list_is_done(
    monkeypatch, status, method, path, body
) -> None:
    """RouterOS's own acknowledgements stay done: a removal's empty list (all 87 the
    lab router answered), an add's row, an update's empty list (all 71)."""
    client = _routeros_client_answering(monkeypatch, status, body)

    assert await client._request(method, path, data={}, force=True) == body


async def test_a_routeros_listing_naming_one_id_twice_removes_nothing() -> None:
    """a listing naming one id twice, once for this
    side's peer and once for another row, was taken, and the delete by that id could
    remove the other."""
    from app.adapters.mikrotik.adapter import _listed, _rows
    from app.adapters.mikrotik.client import MikroTikAPIError
    from app.adapters.wireguard_link import side_name

    twice = [{".id": "*1", "name": "a", "vlan-ids": "10"}, {".id": "*1", "name": "b"}]
    with pytest.raises(MikroTikAPIError, match="one id twice"):
        _rows(twice, "VLAN interface", "name")
    with pytest.raises(MikroTikAPIError, match="one id twice"):
        _listed(twice, "interface", "name")
    # A lookup that does without ids still takes each id it lists once.
    with pytest.raises(MikroTikAPIError, match="one id twice"):
        _rows(twice, "address", need_id=False)

    name = side_name(TUNNEL)
    peers = [{".id": "*22", "interface": name}, {".id": "*22", "interface": "other"}]
    adapter = _routeros_with_side()
    lists = {"/interface/wireguard/peers": peers, "/interface/wireguard": []}
    adapter._api.get = AsyncMock(side_effect=lambda path: lists[path])

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    adapter._api.delete_wireguard_peer.assert_not_awaited()
    adapter._api.delete_wireguard_interface.assert_not_awaited()


@pytest.mark.parametrize(
    ("rows", "problem"),
    [
        pytest.param(
            [{"id": 0, "descr": "a"}, {"id": 0, "descr": "b"}], "one id twice", id="0 twice"
        ),
        pytest.param(
            [{"id": 1, "descr": "a"}, {"id": "1", "descr": "b"}], "one id twice", id="1 and '1'"
        ),
        pytest.param([{"id": True, "descr": "a"}], "without its rows", id="True"),
        pytest.param([{"id": -1, "descr": "a"}], "without its rows", id="-1"),
        pytest.param([{"id": " ", "descr": "a"}], "without its rows", id="blank"),
        pytest.param([{"id": 1.0, "descr": "a"}], "without its rows", id="1.0"),
    ],
)
async def test_a_pfsense_listing_a_removal_relies_on_takes_each_id_once(
    monkeypatch, rows, problem
) -> None:
    """A strict listing (a removal's) names each row by a usable id, once: a list
    position named twice does not say which row a delete removes, and ``True`` is no
    position."""
    from app.adapters.pfsense.client import PfSenseAPIError

    client = _pfsense_answering(monkeypatch, 200, {"status": "ok", "code": 200, "data": rows})
    with pytest.raises(PfSenseAPIError, match=problem):
        await client._list("/vpn/wireguard/peers", strict=True)

    fine = [{"id": 0, "descr": "a"}, {"id": 1, "descr": "b"}, {"id": "x", "descr": "c"}]
    client = _pfsense_answering(monkeypatch, 200, {"status": "ok", "code": 200, "data": fine})
    assert await client._list("/vpn/wireguard/peers", strict=True) == fine


# ── gate 10, ──────────────────────────────────────


def _routeros_client_raw(monkeypatch, status: int, content: bytes) -> Any:
    import app.adapters.mikrotik.client as mt_client

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1",
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                status, content=content, headers={"content-type": "application/json"}
            )
        ),
    )
    client.close = AsyncMock()  # type: ignore[method-assign]
    return client


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b'[{"error":400,"message":"Bad Request"}]', id="an error in a list"),
        pytest.param(b'[{"error":"400","message":"x","detail":"no such item"}]', id="text error"),
        pytest.param(b'[{".id":"*1"}]', id="a row"),
        pytest.param(b'{"ok":true}', id="an object"),
        pytest.param(b"", id="no body"),
    ],
)
async def test_a_routeros_removal_answered_other_than_its_acknowledgement_may_have_been_made(
    monkeypatch, content
) -> None:
    """the error check read objects only, so a removal
    answered 200 with an error in a list was recorded as removed. RouterOS acknowledges
    a removal with an empty list: anything else may or may not have removed it."""
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    client = _routeros_client_raw(monkeypatch, 200, content)

    with counting_device_writes() as ledger:
        with pytest.raises(Exception) as wrote:
            await client._request("POST", "/interface/wireguard/peers/remove", data={}, force=True)

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 1)


async def test_a_routeros_add_answered_with_an_error_row_may_have_been_made(monkeypatch) -> None:
    """An error in a list under a 2xx is RouterOS's refusal where the status says made."""
    from app.services.adapter_staging import outcome_is_unknown

    client = _routeros_client_raw(monkeypatch, 201, b'[{".id":"*1"},{"error":400,"message":"x"}]')

    with pytest.raises(Exception) as wrote:
        await client._request("PUT", "/interface/wireguard", data={"name": "w"}, force=True)

    assert outcome_is_unknown(wrote.value)


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param({".id": "*B "}, id="space after"),
        pytest.param({".id": " *B"}, id="space before"),
        pytest.param({"ret": "*B\n"}, id="ret, a newline after"),
        pytest.param({".id": "*B", "ret": "*C"}, id="two ids"),
        pytest.param({".id": ""}, id="blank"),
    ],
)
def test_a_routeros_id_written_otherwise_than_routeros_writes_it_is_no_row(answer) -> None:
    """an add answered ``*B `` was recorded as it came,
    and the listing's ``*B`` was not that id: the undo took the interface for gone. An
    add answering two ids did not say which row it made."""
    from app.adapters.mikrotik.adapter import RouterOSUnsettledWriteError, _created_id

    with pytest.raises(RouterOSUnsettledWriteError):
        _created_id(answer, "VLAN interface")
    assert _created_id({".id": "*B", "ret": "*B"}, "VLAN interface") == "*B"
    assert _created_id({"ret": "*C"}, "VLAN interface") == "*C"


def test_a_routeros_id_answered_in_two_cases_is_unknown() -> None:
    """``*1a`` taken as made while the listing names
    ``*1A`` read the row as gone on undo, and left it. Two spellings stay two ids."""
    from app.adapters.mikrotik.adapter import RouterOSUnsettledWriteError, _created_id
    from app.adapters.mikrotik.client import _names_its_row

    with pytest.raises(RouterOSUnsettledWriteError):
        _created_id({".id": "*1a", "ret": "*1A"}, "VLAN interface")
    assert not _names_its_row({".id": "*1a", "ret": "*1A"})


async def test_a_routeros_vlan_add_answered_for_another_tag_is_unknown(monkeypatch) -> None:
    """a VLAN 40 add answered with a row carrying VLAN
    30, or with a row the listing held, was taken as made."""
    from app.adapters.mikrotik.adapter import RouterOSUnsettledWriteError, _created_id

    sent = {"name": "vlan40", "interface": "ether2", "vlan-id": "40"}
    other = {".id": "*7", "name": "vlan40", "interface": "ether2", "vlan-id": "30"}
    with pytest.raises(RouterOSUnsettledWriteError):
        _created_id(other, "VLAN interface", sent=sent)
    with pytest.raises(RouterOSUnsettledWriteError):
        _created_id({**other, "vlan-id": "40"}, "VLAN interface", sent=sent, known={"*7"})
    assert _created_id({**other, "vlan-id": "40"}, "VLAN interface", sent=sent) == "*7"


@pytest.mark.parametrize(
    ("sent", "answered", "made"),
    [
        ("10.40.0.7/24", "10.40.0.0/24", True),
        ("10.40.0.0/24", "10.40.0.0/24", True),
        ("10.40.0.7/32", "10.40.0.7", True),
        ("10.40.0.7/24", "10.40.0.9/24", False),
        ("10.40.0.7/24", "10.40.1.0/24", False),
        ("10.40.0.7/24", "10.40.0.0/25", False),
    ],
)
def test_a_routeros_network_add_is_answered_as_its_network(sent, answered, made) -> None:
    """a DHCP network or address-list entry sent as
    10.40.0.7/24 and answered as 10.40.0.0/24 read as another row; the network it lies
    in, and only that, is the row it asked for. An interface address keeps its host
    bits."""
    from app.adapters.mikrotik.adapter import RouterOSUnsettledWriteError, _created_id

    answer = {".id": "*9", "address": answered}
    if made:
        assert _created_id(answer, "DHCP network", sent={"address": sent}, network=True) == "*9"
    else:
        with pytest.raises(RouterOSUnsettledWriteError):
            _created_id(answer, "DHCP network", sent={"address": sent}, network=True)
    if sent != answered and answered != "10.40.0.7":
        with pytest.raises(RouterOSUnsettledWriteError):
            _created_id(answer, "address", sent={"address": sent})


@pytest.mark.parametrize("need_id", [True, False])
def test_a_routeros_listing_with_an_id_written_otherwise_is_refused(need_id) -> None:
    """A listing row whose id has space around it, and a listing naming one id twice,
    are refused whether or not the lookup needs ids
    (a DHCP server is found by its interface, and the id check was skipped)."""
    from app.adapters.mikrotik.adapter import _rows
    from app.adapters.mikrotik.client import MikroTikAPIError

    padded = [{".id": "*1 ", "interface": "vlan40"}]
    doubled = [{".id": "*1", "interface": "vlan40"}, {".id": "*1", "interface": "ether1"}]
    for rows in (padded, doubled):
        with pytest.raises(MikroTikAPIError):
            _rows(rows, "DHCP server", "interface", need_id=need_id)
    kept = [{".id": "*1", "interface": "vlan40"}, {".id": "*2", "interface": "ether1"}]
    assert _rows(kept, "DHCP server", "interface", need_id=need_id) == kept
    if not need_id:
        unlisted = [{"interface": "vlan40"}, {".id": "*2", "interface": "ether1"}]
        assert _rows(unlisted, "DHCP server", "interface", need_id=False) == unlisted


async def test_an_opnsense_openvpn_instance_the_push_did_not_make_is_kept() -> None:
    """with the id the push made (``u1``), every saved
    instance whose description held the tunnel id was deleted too: an operator's
    "Replacement for [FreeSDN tunnel ...]" went with the side. Only ``u1`` goes."""
    box = _opnsense_with_side()
    box._api.get_wireguard_servers = AsyncMock(
        return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
    )
    box._api.get_wireguard_peers = AsyncMock(
        return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
    )
    box._api.get_openvpn_instances = AsyncMock(
        return_value={
            "rows": [
                {"uuid": "u1", "description": f"site b [FreeSDN tunnel {TUNNEL}]"},
                {"uuid": "u2", "description": f"Replacement for [FreeSDN tunnel {TUNNEL}]"},
            ],
            "total": 2,
            "current": 1,
            "rowCount": -1,
        }
    )
    box._api.delete_openvpn_instance = AsyncMock()
    box._api.apply_openvpn_changes = AsyncMock()

    result = await box.remove_vpn_config("aa:bb", TUNNEL, "openvpn", made=("u1",))

    assert result.success, result.error
    assert [c.args[0] for c in box._api.delete_openvpn_instance.await_args_list] == ["u1"]
    box._api.apply_openvpn_changes.assert_awaited_once()

    # Recorded before the push kept its ids: found by the tunnel's mark, as before.
    box._api.delete_openvpn_instance.reset_mock()
    await box.remove_vpn_config("aa:bb", TUNNEL, "openvpn")
    assert sorted(c.args[0] for c in box._api.delete_openvpn_instance.await_args_list) == [
        "u1",
        "u2",
    ]


@pytest.mark.parametrize("refused", ["server", "peer"])
async def test_a_wireguard_template_goes_in_only_whole(refused) -> None:
    """a template asking for a server and a peer, one
    of them refused: the other was made and WireGuard applied, a half-made side in
    effect. A refused server stops the peer; nothing is applied unless both were made;
    what was made is named for its removal."""
    from types import SimpleNamespace

    from app.adapters.opnsense.adapter import OPNsenseAdapter

    created = AsyncMock(return_value={"uuid": "made"})
    refusing = AsyncMock(side_effect=AdapterRefusedError("refused"))
    api = SimpleNamespace(
        add_wireguard_server=refusing if refused == "server" else created,
        add_wireguard_peer=refusing if refused == "peer" else created,
        apply_wireguard_changes=AsyncMock(),
    )
    fake_self = SimpleNamespace(_api=api, _direct_write_force=False)

    result = await OPNsenseAdapter._push_wireguard(
        fake_self, {"server": {"name": "wg0"}, "peer": {"name": "b"}}
    )

    assert not result.success
    api.apply_wireguard_changes.assert_not_awaited()
    if refused == "server":
        api.add_wireguard_peer.assert_not_awaited()
        assert result.data == {} and result.error_code == "WIREGUARD_PUSH_FAILED"
    else:
        assert result.data == {"server": {"uuid": "made"}}
        assert result.error_code == "WIREGUARD_PUSH_PARTIAL"
        assert "nothing was applied" in result.error


# ── gate 10, ─────────────────────


@pytest.mark.parametrize(
    ("body", "acknowledged"),
    [
        pytest.param(b"[]", True, id="an empty list"),
        pytest.param(b"", False, id="no body"),
        pytest.param(b"null", False, id="null"),
        pytest.param(b"false", False, id="false"),
        pytest.param(b"{}", False, id="an empty object"),
        pytest.param(b'[{".id": "*2", "disabled": "false"}]', False, id="a row naming another id"),
        pytest.param(b'{".id": "*1", "error": null}', False, id="its row, a null error"),
    ],
)
async def test_a_routeros_update_is_done_only_when_acknowledged(
    monkeypatch, body, acknowledged
) -> None:
    """an update (``POST .../set``, what the client's
    ``patch`` sends) answered ``null``, ``false`` or a row naming another id passed
    unless it carried ``error``: a DHCP server suppressed on ``*1`` answered with ``*2``
    reported "DHCP suppressed". RouterOS acknowledges an update with an empty list (all
    71 the lab router answered); anything else may or may not have been made."""
    import app.adapters.mikrotik.client as mt_client
    from app.adapters.apply_context import counting_device_writes
    from app.services.adapter_staging import outcome_is_unknown

    sent: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    monkeypatch.setattr(mt_client, "_is_adapter_read_only", lambda: False)
    client = mt_client.MikroTikClient(
        host="192.0.2.1", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1", transport=httpx.MockTransport(answer)
    )
    client.close = AsyncMock()  # type: ignore[method-assign]

    with counting_device_writes() as ledger:
        if acknowledged:
            assert await client.update_dhcp_server("*1", {"disabled": "true"}, force=True) == []
        else:
            with pytest.raises(Exception) as wrote:
                await client.update_dhcp_server("*1", {"disabled": "true"}, force=True)
            assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)

    assert sent == ["POST /rest/ip/dhcp-server/set"]
    expected = (1, 0, 0) if acknowledged else (0, 0, 1)
    assert (ledger.accepted, ledger.refused, ledger.lost) == expected


@pytest.mark.parametrize(
    "made",
    [" u1", "u1 ", "u1\n", "u1\x00", "u1\ud800", "u1\ufffd"],
    ids=["before", "after", "a newline", "a NUL", "a lone surrogate", "U+FFFD"],
)
def test_an_opnsense_create_id_written_otherwise_is_no_proof(made) -> None:
    """a create answered ``" u1 "`` was trimmed and taken
    as proof that ``u1``, another instance, was the push's own; a teardown then deleted
    it. The add is unsettled, and a recorded answer so written proves nothing."""
    from app.adapters.opnsense.client import OPNsenseUnusableIdError, _created
    from app.services.vpn_orchestration import _made_ids

    # An id given that cannot name what was made, said so apart from no id:
    # a removal must not then look for it by its description.
    with pytest.raises(OPNsenseUnusableIdError):
        _created("OpenVPN instance", {"result": "saved", "uuid": made})
    assert _made_ids({"success": True, "data": {"uuid": made}}) == ()
    assert _created("OpenVPN instance", {"result": "saved", "uuid": "u1"})["uuid"] == "u1"


def test_an_id_the_ledger_changed_when_it_stored_it_is_no_proof() -> None:
    """a create answered ``"u1\\x00"`` was kept by the
    ledger as ``"u1\\ufffd"``, which names no instance; the teardown looked for it alone,
    removed nothing and said done. A recorded id the ledger may have changed proves
    nothing: the push is one whose instance no recorded answer names."""
    from app.services.adapter_staging import storable_json
    from app.services.vpn_orchestration import _made_ids

    kept = storable_json({"success": True, "data": {"result": "saved", "uuid": "u1\x00"}})

    assert kept["data"]["uuid"] == "u1\ufffd"
    assert _made_ids(kept) == ()
    assert _made_ids({"success": True, "data": {"uuid": "u1"}}) == ("u1",)


@pytest.mark.parametrize("made", ["u1\x00", " u1", "u 1", "u" * 129])
def test_an_id_masked_when_an_unknown_outcome_was_kept_is_no_proof(made) -> None:
    """Gate 10 piece 1, an unknown outcome's answer keeps a text only when it is
    one id-shaped token, and keeps ``***`` for any other. An id so masked names no
    instance; read as one, a teardown looked for ``***``, removed nothing and said done."""
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER, AdapterResult
    from app.services.adapter_staging import _kept_unknown_answer
    from app.services.vpn_orchestration import _made_ids

    kept = _kept_unknown_answer(AdapterResult(success=False, data={"uuid": made}))

    assert kept[OUTCOME_UNKNOWN_ANSWER]["data"]["uuid"] == "***"
    assert _made_ids(kept) == ()
    assert _made_ids(_kept_unknown_answer(AdapterResult(success=False, data={"uuid": "u1"}))) == (
        "u1",
    )


@pytest.mark.parametrize(
    "made",
    [(" u1 ",), ("u1", "u2 "), ("",), ("u1\ufffd",), ("u1\x00",), ("u1\ud800",)],
    # one the ledger may have changed when it stored
    # it names no instance either.
    ids=["spaced", "one of two", "empty", "U+FFFD", "a NUL", "a lone surrogate"],
)
async def test_an_opnsense_removal_given_an_id_written_otherwise_removes_nothing(made) -> None:
    """the removal trimmed the ids its push recorded;
    ``" u1 "`` took ``u1``, another instance, for the side's. An id written otherwise
    proves nothing: nothing is deleted or applied, and the removal says why."""
    adapter = _opnsense_nothing_saved(
        get_openvpn_instances=AsyncMock(
            return_value={
                "rows": [{"uuid": "u1", "description": "remote office"}],
                "total": 1,
                "current": 1,
                "rowCount": -1,
            }
        ),
        get_openvpn_sessions=AsyncMock(
            return_value={"rows": [], "total": 0, "current": 1, "rowCount": -1}
        ),
        delete_openvpn_instance=AsyncMock(),
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, vpn_type="openvpn", made=made)

    assert result.success is False and "cannot tell which is the side's" in result.error
    adapter._api.delete_openvpn_instance.assert_not_awaited()
    adapter._api.apply_openvpn_changes.assert_not_awaited()


# Release gate 10,.


@pytest.mark.parametrize(
    ("add_answer", "unusable"),
    [
        pytest.param({"result": "saved", "uuid": " u1 "}, True, id="an id with spaces"),
        pytest.param({"result": "saved", "uuid": "u1\ufffd"}, True, id="an id with U+FFFD"),
        pytest.param({"result": "saved", "uuid": ""}, True, id="an empty id"),
        pytest.param({"result": "saved"}, False, id="no id"),
        pytest.param({"result": "saved", "uuid": None}, False, id="a null id"),
    ],
)
async def test_an_opnsense_openvpn_add_answered_with_an_unusable_id_says_so(
    monkeypatch, add_answer, unusable
) -> None:
    """the client refuses a create answered with an id
    that cannot name what it made; the push's failed answer kept no sign of it, and a
    removal after the push was discarded looked for the instance by its description.
    The failed answer says the id was unusable (kept with the change); one with no id
    at all does not."""
    from app.adapters.base import UNUSABLE_ID
    from app.services.vpn_orchestration import _answered_unusable_id

    sent: list[str] = []
    adapter = _opnsense_answering(monkeypatch, add_answer, sent)
    real = adapter._api._client._transport.handle_async_request

    async def openvpn(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/openvpn/instances/add":
            sent.append(request.url.path)
            return httpx.Response(200, json=add_answer)
        return await real(request)

    adapter._api._client._transport.handle_async_request = openvpn  # type: ignore[method-assign]

    result = await adapter.push_vpn_config(
        "aa:bb", {"vpn_type": "openvpn", "tunnel_id": TUNNEL, "instance": {"role": "server"}}
    )

    assert not result.success
    assert result.error_code == OUTCOME_UNKNOWN
    assert sent == ["/api/openvpn/instances/add"]
    assert ((result.data or {}).get(UNUSABLE_ID) is True) is unusable
    recorded = {"outcome_unknown": {"success": False, "data": result.data}}
    assert _answered_unusable_id(recorded) is unusable


async def test_a_routeros_interface_add_answered_with_another_row_is_unsettled(
    monkeypatch,
) -> None:
    """an add answered with a row of another name is
    not the row it made: the side may be on the router, and nothing more is added."""
    sent: list[str] = []
    other = lambda: httpx.Response(201, json={".id": "*21", "name": "wg-office"})  # noqa: E731
    adapter = _routeros_answering(monkeypatch, other, other, sent)

    result = await _push(adapter)

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    assert "PUT /rest/interface/wireguard/peers" not in sent


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param({".id": "*9", "bridge": "bridge2", "vlan-ids": "20"}, id="another bridge"),
        pytest.param({".id": "*9", "bridge": "bridge1", "vlan-ids": "30"}, id="another tag"),
        pytest.param({".id": "*7", "bridge": "bridge1", "vlan-ids": "20"}, id="a row it had"),
    ],
)
async def test_a_routeros_bridge_vlan_answered_with_another_entry_is_not_made(
    answer: dict[str, Any],
) -> None:
    """the bridge VLAN add passed no check, so another
    bridge's entry for the tag could be taken as made, and the distribution's undo
    removed it. Its outcome is unknown, and no entry id is given for an undo."""
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=[{"name": "bridge1"}])
    api.get_bridge_vlans = AsyncMock(
        return_value=[{".id": "*7", "bridge": "bridge2", "vlan-ids": "30"}]
    )
    api.add_bridge_vlan = AsyncMock(return_value=answer)
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.create_vlan(20, name="guest")

    assert not result.success and result.error_code == OUTCOME_UNKNOWN, result
    assert not (result.data or {}).get("entry_id")


async def test_a_routeros_vlan_address_answered_with_another_host_is_unsettled() -> None:
    """addresses were compared by their network, so a
    gateway asked for as 10.30.0.1/24 and answered as 10.30.0.99/24 was taken as made."""
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    fake = MagicMock()
    fake.get_vlan_interfaces = AsyncMock(return_value=[])
    fake.get = AsyncMock(return_value=[])
    fake.add_vlan_interface = AsyncMock(return_value={".id": "*5"})
    fake.add_ip_address = AsyncMock(
        return_value={".id": "*6", "address": "10.30.0.99/24", "interface": "cams"}
    )
    adapter._api = fake  # type: ignore[assignment]

    result = await adapter.create_vlan_interface(
        30, name="cams", subnet="10.30.0.0/24", gateway_ip="10.30.0.1", parent_if="ether2"
    )

    assert not result.success and result.error_code == OUTCOME_UNKNOWN, result


def _listing(rows: list[dict[str, Any]]) -> AsyncMock:
    return AsyncMock(return_value={"rows": rows, "total": len(rows), "current": 1, "rowCount": -1})


def _box_with_two_pushes() -> OPNsenseAdapter:
    """A side pushed twice: an earlier template push's peer ``old-<tag>`` beside the
    instance and peer ``s2s-<tag>`` the latest push made."""
    from app.adapters.opnsense.adapter import _tunnel_tag

    tag = _tunnel_tag(TUNNEL)
    box = _opnsense_with_side()
    box._api.get_wireguard_servers = _listing([{"uuid": "s-new", "name": f"s2s-{tag}"}])
    box._api.get_wireguard_peers = _listing(
        [{"uuid": "p-new", "name": f"s2s-{tag}"}, {"uuid": "p-old", "name": f"old-{tag}"}]
    )
    return box


async def test_an_opnsense_wireguard_undo_removes_only_what_its_push_made() -> None:
    """the undo of a push removed every WireGuard
    object carrying the tunnel's tag, an earlier push's peer too, and the group read
    the side as undone. It removes what its push's answer names; a teardown removes
    every object of the tunnel, as before."""
    box = _box_with_two_pushes()

    result = await box.remove_vpn_config("aa:bb", TUNNEL, "wireguard", made=("s-new", "p-new"))

    assert result.success, result.error
    assert [c.args[0] for c in box._api.delete_wireguard_peer.await_args_list] == ["p-new"]
    assert [c.args[0] for c in box._api.delete_wireguard_server.await_args_list] == ["s-new"]

    box._api.delete_wireguard_peer.reset_mock()
    await box.remove_vpn_config("aa:bb", TUNNEL)
    assert sorted(c.args[0] for c in box._api.delete_wireguard_peer.await_args_list) == [
        "p-new",
        "p-old",
    ]


async def test_an_opnsense_wireguard_undo_without_its_push_ids_removes_nothing() -> None:
    """without the ids its push's answer gave, an
    undo cannot tell that push's objects from an earlier one's: nothing goes, and it
    does not read as undone. Nor is WireGuard applied for a side still running with
    nothing saved (joint)."""
    box = _box_with_two_pushes()

    result = await box.remove_vpn_config("aa:bb", TUNNEL, "wireguard")

    assert not result.success
    assert result.error_code == "UNCLEAR_PUSH_ID"
    box._api.delete_wireguard_peer.assert_not_awaited()
    box._api.delete_wireguard_server.assert_not_awaited()
    box._api.apply_wireguard_changes.assert_not_awaited()

    running = _opnsense_nothing_saved(
        get_wireguard_handshakes=_listing([{"type": "interface", "ifname": _wg_name()}])
    )
    result = await running.remove_vpn_config("aa:bb", TUNNEL, "wireguard")
    assert result.error_code == "UNCLEAR_PUSH_ID"
    running._api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize(
    "made", [pytest.param(("s-a", "p-a"), id="its pushes' ids"), pytest.param((), id="none")]
)
async def test_an_opnsense_teardown_keeps_an_instance_that_only_names_the_tunnel(made) -> None:
    """a WireGuard-only tunnel's teardown took any
    saved OpenVPN instance whose description held its id: another tunnel's, described
    "Replacement for <id>", was deleted and OpenVPN applied."""
    box = _opnsense_with_side()
    box._api.get_wireguard_servers = _listing([])
    box._api.get_wireguard_peers = _listing([])
    box._api.get_openvpn_instances = _listing(
        [{"uuid": "b1", "description": f"Replacement for {TUNNEL} [FreeSDN tunnel other]"}]
    )
    box._api.delete_openvpn_instance = AsyncMock()

    await box.remove_vpn_config("aa:bb", TUNNEL, made=made)

    box._api.delete_openvpn_instance.assert_not_awaited()
    box._api.apply_openvpn_changes.assert_not_awaited()


def test_a_wireguard_push_answer_names_what_it_made() -> None:
    """the ids an undo removes come from the push's
    answer: the link push's instance and peer ids, the template push's create answers,
    an OpenVPN push's ``uuid``; a kept answer's masked text is no id."""
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER
    from app.services.vpn_orchestration import _made_ids, _pushed_ids

    link = {"success": True, "data": {"server": "s1", "peer": "p1", "name": "s2s-x"}}
    template = {"data": {"server": {"result": "saved", "uuid": "s2"}, "peer": {"uuid": "p2"}}}
    assert _pushed_ids(link) == ("s1", "p1")
    assert _pushed_ids(template) == ("s2", "p2")
    assert _pushed_ids({"data": {"uuid": "o1"}}) == ("o1",)
    kept = {OUTCOME_UNKNOWN_ANSWER: {"data": {"server": "s3", "peer": "***"}}}
    assert _pushed_ids(kept) == ("s3",)
    assert _pushed_ids({"data": {"server": " s4", "peer": ""}}) == ()
    # A teardown's ids name OpenVPN instances only: WireGuard ids among them turned off
    # its search by the push's mark.
    assert _made_ids(link) == () and _made_ids(template) == ()
    assert _made_ids({"data": {"uuid": "o1"}}) == ("o1",)


async def test_an_opnsense_instance_whose_mark_cannot_tell_keeps_the_teardown_open() -> None:
    """a stopped instance recorded before its id
    was, its description edited around the mark, was skipped and the teardown said
    done, leaving it on the gateway. Its removal fails and says why; nothing goes."""
    box = _opnsense_with_side()
    box._api.get_wireguard_servers = _listing([])
    box._api.get_wireguard_peers = _listing([])
    box._api.get_openvpn_instances = _listing(
        [{"uuid": "a1", "description": f"HQ {MARK} (maintenance)"}]
    )
    box._api.delete_openvpn_instance = AsyncMock()

    result = await box.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success
    assert "cannot tell it is the side's" in result.error
    box._api.delete_openvpn_instance.assert_not_awaited()
    box._api.apply_openvpn_changes.assert_not_awaited()


async def test_an_opnsense_undo_never_takes_an_unmarked_object_its_answer_named() -> None:
    """the undo took any object whose uuid
    the push's answer named; a wrong id there named an operator's peer, and the undo
    deleted it. Only an object that also carries the tunnel's mark goes; the other is
    left, and the undo does not read as done."""
    box = _box_with_two_pushes()
    from app.adapters.opnsense.adapter import _tunnel_tag

    tag = _tunnel_tag(TUNNEL)
    box._api.get_wireguard_peers = _listing(
        [{"uuid": "p-new", "name": f"s2s-{tag}"}, {"uuid": "x-op", "name": "operator-peer"}]
    )

    result = await box.remove_vpn_config(
        "aa:bb", TUNNEL, "wireguard", made=("s-new", "p-new", "x-op")
    )

    assert not result.success
    assert "does not carry this tunnel's mark" in result.error
    assert [c.args[0] for c in box._api.delete_wireguard_peer.await_args_list] == ["p-new"]
