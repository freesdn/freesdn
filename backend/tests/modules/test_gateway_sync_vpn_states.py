# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E445: the imported VPN tunnels are the gateway's, with the state it gives. PostgreSQL.

OPNsense answers its peers, servers, instances and IPsec SAs as ``{"rows": [...]}``,
which was not read: the VPN tab held one nameless WireGuard row, its settings, "down".
RouterOS and OpenWrt give a tunnel no state, and every one of theirs was "down" too. A
tunnel is up where a handshake or an active peer says so, and unknown where the device
says nothing.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from app.adapters.opnsense.aggregate_inventory import vpn_payload
from app.modules.gateway.models import ImportedVPNTunnel
from app.modules.gateway.schemas import ImportedVPNResponse
from app.modules.gateway.services import sync_service
from app.modules.gateway.services.sync_service import SyncService
from tests.modules.test_gateway_sync_vendor_values import _Adapter, _gateway, _rows


async def _tunnels(db: Any, gw: Any, answer: Any, monkeypatch: Any) -> dict[str, tuple[str, str]]:
    """One sync with the gateway's VPN answer: name -> (type, state) of what is stored."""
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: _Adapter(vpn=answer))
    result = await SyncService(db).sync_gateway(gw.id)
    assert result["status"] == "success"
    db.expire_all()
    await db.refresh(gw)
    rows = await _rows(db, ImportedVPNTunnel, gw)
    assert len({row.name for row in rows}) == len(rows)
    return {row.name: (row.vpn_type, row.status) for row in rows}


def _page(*rows: dict[str, Any]) -> dict[str, Any]:
    return {"rows": list(rows), "rowCount": len(rows), "total": len(rows), "current": 1}


def _sa(src: str, dst: str, spi: str, **more: Any) -> dict[str, Any]:
    return {"id": spi, "src": src, "dst": dst, "spi": spi, "reqid": "1", "state": "mature", **more}


HERE, THERE = "192.0.2.1", "198.51.100.7"


def _opnsense(*, peers=(), servers=(), instances=(), sas=()) -> dict[str, Any]:
    """The adapter's own answer, from OPNsense's pages."""
    return vpn_payload(
        {"general": {"enabled": "1"}},
        _page(*peers),
        _page(*servers),
        {"11": {"name": "roadwarrior", "mode": "server", "vpnid": "1"}} if instances else [],
        _page(*instances),
        _page(*sas),
    )


async def test_opnsense_tunnels_are_read_and_its_settings_are_none(db_session, monkeypatch) -> None:
    gw = await _gateway(db_session, "opnsense")
    answer = _opnsense(
        servers=[{"uuid": "s1", "name": "wg-office", "enabled": "1", "privkey": "secret-1"}],
        peers=[
            {"uuid": "p1", "name": "branch", "enabled": "1", "psk": "secret-2"},
            {"uuid": "p2", "name": "old-laptop", "enabled": "0"},
        ],
        instances=[
            {
                "uuid": "o1",
                "description": "roadwarrior",
                "role": "server",
                "enabled": "1",
                "local": "192.0.2.1",
                "remote": "",
            },
            {"uuid": "o2", "description": "", "role": "client", "enabled": "1"},
        ],
        # One tunnel: both directions, and the pair that is taking over from the old one.
        sas=[
            _sa(HERE, THERE, "c1", state="dying"),
            _sa(THERE, HERE, "c2", state="dying"),
            _sa(HERE, THERE, "c3"),
            _sa(THERE, HERE, "c4"),
            _sa(HERE, "203.0.113.9", "c5", reqid="2", phase1desc="site-c"),
            _sa(HERE, "203.0.113.10", "c6", reqid="3", state="larval"),
        ],
    )

    assert await _tunnels(db_session, gw, answer, monkeypatch) == {
        "wg-office": ("wireguard", "unknown"),
        "branch": ("wireguard", "unknown"),
        "old-laptop": ("wireguard", "down"),  # switched off
        "roadwarrior": ("openvpn", "unknown"),
        "o2": ("openvpn", "unknown"),  # it has no description
        f"{HERE} - {THERE}": ("ipsec", "up"),
        "site-c": ("ipsec", "up"),
    }
    rows = await _rows(db_session, ImportedVPNTunnel, gw)
    assert not [row for row in rows if "secret-" in str(row.raw_data)]
    listed = {row.name: ImportedVPNResponse.model_validate(row) for row in rows}
    assert listed["roadwarrior"].local_config == {"address": "192.0.2.1"}


async def test_an_opnsense_without_a_tunnel_keeps_no_row(db_session, monkeypatch) -> None:
    """The settings row stored before, and an IPsec tunnel that went, would stay for good."""
    gw = await _gateway(db_session, "opnsense")
    up = _opnsense(sas=[_sa(HERE, THERE, "c1")])
    assert await _tunnels(db_session, gw, up, monkeypatch) == {f"{HERE} - {THERE}": ("ipsec", "up")}
    assert await _tunnels(db_session, gw, _opnsense(), monkeypatch) == {}


def _routeros(**parts: Any) -> dict[str, Any]:
    return {
        "ipsec": {
            "policies": [{".id": "*1", "dst-address": "::/0", "template": "true"}],
            "peers": parts.get("ipsec_peers", []),
            "active": parts.get("active", []),
        },
        "wireguard": {
            "interfaces": parts.get("interfaces", []),
            "peers": parts.get("peers", []),
        },
        "l2tp": {"enabled": "false", "authentication": "mschap2"},
        "pptp": {"enabled": "false", "authentication": "mschap2"},
    }


def _wg(name: str, **more: Any) -> dict[str, Any]:
    return {".id": f"*{name}", "name": name, "running": "true", "disabled": "false", **more}


async def test_a_routeros_tunnel_is_up_by_a_handshake_or_a_session(db_session, monkeypatch) -> None:
    gw = await _gateway(db_session, "mikrotik")
    answer = _routeros(
        interfaces=[_wg("wg-live"), _wg("wg-quiet"), _wg("wg-off", disabled="true")],
        peers=[
            _wg("peer-live", interface="wg-live", **{"last-handshake": "1m25s"}),
            _wg("peer-old", interface="wg-quiet", **{"last-handshake": "3h2m"}),
            _wg("peer-never", interface="wg-quiet"),
            _wg("peer-off", interface="wg-off", disabled="true", **{"last-handshake": "20s"}),
        ],
        ipsec_peers=[
            {".id": "*1", "name": "hq", "address": "198.51.100.7/32", "disabled": "false"},
            {".id": "*2", "name": "branch", "address": "198.51.100.8/32", "disabled": "false"},
            {".id": "*3", "name": "by-name", "address": "vpn.example.test", "disabled": "false"},
        ],
        active=[
            {".id": "*A", "remote-address": "198.51.100.7", "state": "established"},
            {".id": "*B", "remote-address": "198.51.100.8", "state": "message-1-sent"},
            {".id": "*C", "remote-address": "203.0.113.40", "state": "established"},
        ],
    )

    assert await _tunnels(db_session, gw, answer, monkeypatch) == {
        "wg-live": ("wireguard", "up"),
        "wg-quiet": ("wireguard", "unknown"),  # running, and no peer of it answers
        "wg-off": ("wireguard", "down"),
        "peer-live": ("wireguard", "up"),
        "peer-old": ("wireguard", "unknown"),
        "peer-never": ("wireguard", "unknown"),
        "peer-off": ("wireguard", "down"),
        "hq": ("ipsec", "up"),
        "branch": ("ipsec", "unknown"),
        "by-name": ("ipsec", "unknown"),
        "203.0.113.40": ("ipsec", "up"),  # which peer it is of is not said
    }


async def test_the_last_known_tunnels_are_not_up_once_none_is_answered(
    db_session, monkeypatch
) -> None:
    """An empty answer keeps the rows (it can be a glitch); "up" would stay for good."""
    gw = await _gateway(db_session, "mikrotik")
    live = _routeros(
        interfaces=[_wg("wg1")],
        peers=[_wg("p1", interface="wg1", **{"last-handshake": "10s"})],
    )
    assert (await _tunnels(db_session, gw, live, monkeypatch))["p1"] == ("wireguard", "up")
    assert await _tunnels(db_session, gw, _routeros(), monkeypatch) == {
        "wg1": ("wireguard", "unknown"),
        "p1": ("wireguard", "unknown"),
    }


@pytest.mark.parametrize(
    ("vendor", "answer", "expected"),
    [
        (
            "openwrt",
            {
                "tunnels": {
                    "wireguard": [{"name": "wg0", "listen_port": "51820", "addresses": []}],
                    "openvpn": [
                        {"name": "office", "enabled": True, "proto": "udp", "dev": "tun0"},
                        {"name": "sample_server", "enabled": False, "proto": "udp", "dev": "tun"},
                    ],
                }
            },
            {
                "wg0": ("wireguard", "unknown"),
                "office": ("openvpn", "unknown"),
                "sample_server": ("openvpn", "down"),
            },
        ),
        (
            "pfsense",
            {
                "openvpn": [{"name": "branch-vpn", "status": "up", "role": "server"}],
                "wireguard": {"tunnels": [{"id": 0, "name": "tun_wg0"}], "peers": []},
                "ipsec": [{"id": 0, "con_id": "con1", "state": "ESTABLISHED"}],
            },
            {
                "branch-vpn": ("openvpn", "up"),
                "tun_wg0": ("wireguard", "unknown"),
                "con1": ("ipsec", "up"),
            },
        ),
    ],
)
async def test_the_other_vendors_states(
    db_session, monkeypatch, vendor: str, answer: Any, expected: dict[str, Any]
) -> None:
    gw = await _gateway(db_session, vendor)
    assert await _tunnels(db_session, gw, answer, monkeypatch) == expected
    [stored, *_] = await _rows(db_session, ImportedVPNTunnel, gw)
    assert (datetime.now(UTC) - stored.last_synced_at).total_seconds() < 60


async def test_a_tunnel_stored_with_a_text_end_does_not_fail_the_list(db_session: Any) -> None:
    """Found with E445: an older sync stored OpenVPN's address as it came, and that row
    made the whole VPN list answer 500 until the next sync."""
    gw = await _gateway(db_session, "openwrt")
    db_session.add(
        ImportedVPNTunnel(
            organization_id=gw.org_id,
            site_id=gw.site_id,
            device_id=gw.id,
            external_id="1",
            name="roadwarrior",
            vpn_type="openvpn",
            status="up",
            local_config=HERE,
            remote_config=None,
            last_synced_at=datetime.now(UTC),
        )
    )
    await db_session.commit()

    [row] = await _rows(db_session, ImportedVPNTunnel, gw)
    shown = ImportedVPNResponse.model_validate(row)

    assert (shown.local_config, shown.remote_config) == ({"address": HERE}, {})
