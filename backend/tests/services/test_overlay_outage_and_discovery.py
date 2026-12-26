# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The overlay monitor through a daemon's outage, and what discovery announces.

With VPN mode "off" (the shipped default, where Tailscale runs in a container of its own)
overlay discovery and its monitor did nothing, connected or not (E310). In the other modes
a stopped daemon read as a mesh without peers: every peer was reported offline and the
overlay itself never unreachable (E309). The monitor announced devices FreeSDN manages
already, and every restart of a process announced every peer again (E317). The page was not
told of a mesh this node is off (E1525).

No database: the organization and the managed devices are given, Valkey is in memory.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.api.v1.endpoints import vpn as vpn_ep
from app.core import celery_app, events
from app.core.config import settings
from app.services import overlay_discovery, vpn_integration
from app.tasks import overlay_monitor


class _Valkey:
    def __init__(self) -> None:
        self.values: dict[str, Any] = {}

    def get(self, key: str) -> Any:
        return self.values.get(key)

    def set(self, key: str, value: Any, ex: int | None = None, **_kw: Any) -> bool:
        self.values[key] = value
        return True

    def exists(self, key: str) -> int:
        return int(key in self.values)

    def smembers(self, key: str) -> set[str]:
        return set(self.values.get(key, set()))

    def sadd(self, key: str, *members: str) -> int:
        self.values.setdefault(key, set()).update(members)
        return len(members)

    def expire(self, *_a: Any) -> bool:
        return True


class _Mesh:
    """A Tailscale and a NetBird daemon, each up or not, with their peers."""

    def __init__(self) -> None:
        self.tailscale_up, self.netbird_up = True, False
        self.tailscale_state, self.netbird_state = "Error", "Error"  # while it is not up
        self.netbird_says = ""  # its daemon's own word for it, when it answers
        self.nodes = {"100.64.0.7": True, "100.64.0.8": True}
        self.netbird_peers: list[dict[str, Any]] = []
        self.tailscale = SimpleNamespace(get_status=self._tailscale)
        self.netbird = SimpleNamespace(get_status=self._netbird, list_peers=self._peers)

    async def _tailscale(self, refresh: bool = False) -> Any:
        nodes = self.nodes if self.tailscale_up else {}
        return SimpleNamespace(
            is_connected=self.tailscale_up,
            backend_state="Running" if self.tailscale_up else self.tailscale_state,
            peers=[
                SimpleNamespace(
                    primary_ip=ip,
                    online=online,
                    hostname=f"node-{ip[-1]}",
                    dns_name=f"node-{ip[-1]}",
                    os="linux",
                    tags=[],
                )
                for ip, online in nodes.items()
            ],
        )

    async def _peers(self) -> list[dict[str, Any]]:
        return self.netbird_peers if self.netbird_up else []

    async def _netbird(self, refresh: bool = False) -> dict[str, Any]:
        return {
            "connected": self.netbird_up,
            "management_state": "Running" if self.netbird_up else self.netbird_state,
            "daemon_status": "Connected" if self.netbird_up else self.netbird_says,
            "peers": await self._peers(),
        }


@pytest.fixture
def overlay(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    mesh, valkey, org_id = _Mesh(), _Valkey(), str(uuid4())
    o = SimpleNamespace(mesh=mesh, valkey=valkey, managed=[], events=[], answers=True)

    class _Session:
        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def execute(self, *_a: Any, **_k: Any) -> Any:
            return list(o.managed)

    async def _publish(event: Any, *_a: Any, **_k: Any) -> None:
        o.events.append(event)

    async def _answers() -> bool:
        return o.answers

    monkeypatch.setattr(settings, "VPN_MODE", "off")
    monkeypatch.setattr(celery_app, "_get_solo_redis", lambda: valkey)
    monkeypatch.setattr(overlay_monitor, "CelerySessionLocal", _Session)
    monkeypatch.setattr(overlay_monitor, "_appliance_org_id", AsyncMock(return_value=org_id))
    monkeypatch.setattr(events, "get_event_bus", lambda: SimpleNamespace(publish=_publish))
    monkeypatch.setattr(vpn_integration, "_tailscaled_answers", _answers)
    monkeypatch.setattr(overlay_discovery, "_tailscaled_answers", _answers, raising=False)
    monkeypatch.setattr(overlay_discovery, "get_vpn_manager", lambda: mesh)
    monkeypatch.setattr(overlay_discovery, "TailscaleService", lambda *_a, **_k: mesh.tailscale)
    monkeypatch.setattr(overlay_discovery, "_announced_peers", set())
    return o


def _poll(overlay: SimpleNamespace) -> list[tuple[str, str | None]]:
    """One cycle: what it published, as (event, address)."""
    overlay.events.clear()
    result = asyncio.run(overlay_monitor._poll_overlay_health())
    overlay.result = result
    return [(e.event_type, (e.payload or {}).get("address")) for e in overlay.events]


def test_the_shipped_mode_polls_the_tailscale_container(overlay: SimpleNamespace) -> None:
    """E310."""
    assert sorted(_poll(overlay)) == [
        ("overlay.peer.discovered", "100.64.0.7"),
        ("overlay.peer.discovered", "100.64.0.8"),
    ]
    overlay.mesh.nodes["100.64.0.8"] = False

    assert _poll(overlay) == [("overlay.peer.offline", "100.64.0.8")]


async def test_discovery_lists_the_tailscale_containers_peers(overlay: SimpleNamespace) -> None:
    """E310: "Discover overlay devices" answered an empty list with the node connected."""
    found = await overlay_discovery.discover_overlay_devices()

    assert [d["address"] for d in found] == ["100.64.0.7", "100.64.0.8"]


def test_without_an_overlay_nothing_is_asked(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E310, the control: an install without a VPN is not queried or warned about."""
    overlay.answers = False
    org = AsyncMock(return_value=None)
    monkeypatch.setattr(overlay_monitor, "_appliance_org_id", org)

    assert _poll(overlay) == []
    assert overlay.result["reason"] == "vpn_off"
    org.assert_not_awaited()


@pytest.mark.parametrize("mode", ["off", "sidecar"])
def test_a_stopped_daemon_is_one_event_and_its_return_another(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """E309: it was an offline alert for each peer, and none came back online."""
    monkeypatch.setattr(settings, "VPN_MODE", mode)
    _poll(overlay)
    overlay.mesh.tailscale_up, overlay.answers = False, False

    assert _poll(overlay) == [("overlay.status.unreachable", None)]
    assert _poll(overlay) == []

    overlay.mesh.tailscale_up, overlay.answers = True, True
    overlay.mesh.nodes["100.64.0.8"] = False
    assert _poll(overlay) == [
        ("overlay.status.online", None),
        ("overlay.peer.offline", "100.64.0.8"),
    ]


@pytest.mark.parametrize("state", ["Stopped", "NeedsLogin", "NeedsMachineAuth"])
def test_a_node_its_user_disconnected_is_not_unreachable(
    overlay: SimpleNamespace, state: str
) -> None:
    """E309: Disconnect on the Tailscale page was a HIGH overlay.status.unreachable. The
    daemon answers, and says that it is off."""
    _poll(overlay)
    overlay.mesh.tailscale_up, overlay.mesh.tailscale_state = False, state

    assert _poll(overlay) == []
    assert _poll(overlay) == []

    overlay.mesh.tailscale_up = True  # its peers were remembered
    overlay.mesh.nodes["100.64.0.8"] = False
    assert _poll(overlay) == [("overlay.peer.offline", "100.64.0.8")]


def test_a_daemon_back_from_an_outage_but_off_is_not_online_yet(
    overlay: SimpleNamespace,
) -> None:
    """E309: "online" follows "unreachable" when its peers can be read again."""
    _poll(overlay)
    overlay.mesh.tailscale_up = False
    assert _poll(overlay) == [("overlay.status.unreachable", None)]

    overlay.mesh.tailscale_state = "Stopped"
    assert _poll(overlay) == []

    overlay.mesh.tailscale_up = True
    assert _poll(overlay) == [("overlay.status.online", None)]


@pytest.mark.parametrize("says", ["Idle", "NeedsLogin"])
def test_a_netbird_its_user_disconnected_is_not_unreachable(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, says: str
) -> None:
    """E309: ``netbird down`` and a logout."""
    monkeypatch.setattr(settings, "VPN_MODE", "sidecar")
    peer = {"ip": "100.90.0.2", "hostname": "branch.netbird.cloud", "status": "connected"}
    overlay.mesh.netbird_up, overlay.mesh.netbird_peers = True, [peer]
    _poll(overlay)
    overlay.mesh.netbird_up, overlay.mesh.netbird_state = False, "Disconnected"
    overlay.mesh.netbird_says = says
    assert _poll(overlay) == []

    overlay.mesh.netbird_state, overlay.mesh.netbird_says = "NotRunning", ""  # an outage
    assert _poll(overlay) == [("overlay.status.unreachable", None)]


@pytest.mark.parametrize("says", ["Connecting", "SessionExpired", ""])
def test_a_netbird_without_its_management_server_was_not_switched_off(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, says: str
) -> None:
    """E309: its management server away read as "disconnected by its user", so the outage
    was silent. An older version does not say why."""
    monkeypatch.setattr(settings, "VPN_MODE", "sidecar")
    peer = {"ip": "100.90.0.2", "hostname": "branch.netbird.cloud", "status": "connected"}
    overlay.mesh.netbird_up, overlay.mesh.netbird_peers = True, [peer]
    _poll(overlay)

    overlay.mesh.netbird_up, overlay.mesh.netbird_state = False, "Disconnected"
    overlay.mesh.netbird_says = says

    assert _poll(overlay) == [("overlay.status.unreachable", None)]


def test_netbirds_own_word_is_read() -> None:
    """E309: from ``netbird status --json``."""
    from app.adapters.mesh_status import parse_netbird_status

    down = {"management": {"connected": False}, "signal": {"connected": False}, "peers": None}
    assert parse_netbird_status({**down, "daemonStatus": "Idle"})["daemon_status"] == "Idle"
    assert parse_netbird_status(down)["daemon_status"] == ""


def test_each_overlay_has_its_own_outage(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E309: both were lost, then Tailscale was disconnected by its user. NetBird's return
    was not told, and neither was its next outage: "unreachable" stood for both."""
    monkeypatch.setattr(settings, "VPN_MODE", "sidecar")
    peer = {"ip": "100.90.0.2", "hostname": "branch.netbird.cloud", "status": "connected"}
    overlay.mesh.netbird_up, overlay.mesh.netbird_peers = True, [peer]
    _poll(overlay)
    overlay.mesh.tailscale_up = overlay.mesh.netbird_up = False
    assert _poll(overlay) == [("overlay.status.unreachable", None)]
    assert overlay.events[0].payload["detail"].startswith("NetBird and Tailscale: ")

    overlay.mesh.tailscale_state, overlay.mesh.netbird_up = "Stopped", True
    assert _poll(overlay) == [("overlay.status.online", None)]
    assert overlay.events[0].payload["detail"].startswith("NetBird: ")
    assert _poll(overlay) == []

    overlay.mesh.netbird_up = False
    assert _poll(overlay) == [("overlay.status.unreachable", None)]
    assert overlay.events[0].payload["detail"].startswith("NetBird: ")

    overlay.mesh.tailscale_up = overlay.mesh.netbird_up = True
    assert _poll(overlay) == [("overlay.status.online", None)]


def test_the_other_mesh_is_still_watched_during_an_outage(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E309: two meshes, one down. The peers of the other one still alert."""
    monkeypatch.setattr(settings, "VPN_MODE", "sidecar")
    peer = {"ip": "100.90.0.2", "hostname": "branch.netbird.cloud", "status": "connected"}
    overlay.mesh.netbird_up, overlay.mesh.netbird_peers = True, [peer]
    _poll(overlay)
    overlay.mesh.tailscale_up = False
    peer["status"] = "disconnected"

    assert sorted(_poll(overlay), key=str) == [
        ("overlay.peer.offline", "100.90.0.2"),
        ("overlay.status.unreachable", None),
    ]


def test_a_managed_device_is_not_announced(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E317: as on the VPN page, a device FreeSDN manages is not "discovered"."""
    monkeypatch.setattr(settings, "VPN_MODE", "sidecar")
    overlay.managed = [SimpleNamespace(id=uuid4(), ip_address="100.64.0.7", name="branch")]

    assert _poll(overlay) == [("overlay.peer.discovered", "100.64.0.8")]


def test_a_restart_does_not_announce_the_same_peers_again(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E317: the set of announced peers was each process's own."""
    monkeypatch.setattr(settings, "VPN_MODE", "sidecar")
    assert len(_poll(overlay)) == 2

    overlay_discovery._announced_peers.clear()  # another process, or after a restart

    assert _poll(overlay) == []


def test_without_valkey_a_process_still_announces_once(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E317, the control."""
    monkeypatch.setattr(settings, "VPN_MODE", "sidecar")

    async def _twice() -> list[int]:
        peers = await overlay_discovery.discover_overlay_devices()
        return [
            await overlay_discovery.emit_overlay_discovery(peers, organization_id="org")
            for _ in range(2)
        ]

    def _no_valkey() -> Any:
        raise OSError("valkey unreachable")

    monkeypatch.setattr(celery_app, "_get_solo_redis", _no_valkey)

    assert asyncio.run(_twice()) == [2, 0]


@pytest.mark.parametrize(
    ("configured", "up", "answers", "saved", "expected"),
    [
        ("off", True, True, (), (2, "sidecar", [])),
        ("off", False, True, (), (0, "sidecar", ["tailscale"])),
        ("sidecar", False, False, ("netbird",), (0, "sidecar", ["netbird"])),
        ("userspace", True, True, ("netbird",), (2, "userspace", ["netbird"])),
        ("off", False, False, ("tailscale",), (0, "sidecar", ["tailscale"])),
        ("off", False, False, (), (0, "off", [])),
    ],
    ids=[
        "its_own_container",
        "no_word",
        "a_saved_mesh_is_down",
        "one_of_two",
        "its_container_stopped",
        "no_overlay",
    ],
)
async def test_the_page_is_told_what_was_not_read(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch,
    configured: str, up: bool, answers: bool, saved: tuple[str, ...], expected: Any,
) -> None:  # fmt: skip
    """E867: it answered the setting, "off" with the shipped Tailscale container connected,
    and a mesh that could not be read was an empty list without a word. With that container
    stopped, the usual outage, it still did."""

    async def _count(_session: Any, _org: Any, vpn_type: str) -> int:
        return int(vpn_type in saved)

    async def _answers() -> bool:
        return overlay.answers

    monkeypatch.setattr(settings, "VPN_MODE", configured)
    monkeypatch.setattr(vpn_ep, "_tailscaled_answers", _answers)
    monkeypatch.setattr(vpn_ep, "_org_vpn_type_count", _count)
    overlay.mesh.tailscale_up, overlay.answers = up, answers
    session = SimpleNamespace(execute=AsyncMock(return_value=SimpleNamespace(all=list)))

    reply = await vpn_ep.discover_overlay(
        session=session, user=SimpleNamespace(organization_id=uuid4())
    )

    assert (reply["count"], reply["mode"], reply["unread"]) == expected
    assert reply["disconnected"] == []


@pytest.mark.parametrize(
    ("tailscale", "netbird", "saved", "disconnected", "unread"),
    [
        ("Stopped", "", (), ["tailscale"], []),
        ("NeedsMachineAuth", "Idle", ("netbird",), ["netbird", "tailscale"], []),
        # Nobody set NetBird up: its daemon is simply not there, or idle in the image.
        ("Stopped", "Idle", (), ["tailscale"], []),
        ("Error", "NeedsLogin", ("netbird",), ["netbird"], ["tailscale"]),
    ],
)
async def test_the_page_is_told_which_mesh_this_node_is_off(
    overlay: SimpleNamespace, monkeypatch: pytest.MonkeyPatch,
    tailscale: str, netbird: str, saved: tuple[str, ...],
    disconnected: list[str], unread: list[str],
) -> None:  # fmt: skip
    """E1525: the list was empty, or without that mesh's peers, and nothing said why."""

    async def _count(_session: Any, _org: Any, vpn_type: str) -> int:
        return int(vpn_type in saved)

    async def _answers() -> bool:
        return True

    monkeypatch.setattr(vpn_ep, "_tailscaled_answers", _answers)
    monkeypatch.setattr(vpn_ep, "_org_vpn_type_count", _count)
    overlay.mesh.tailscale_up, overlay.mesh.tailscale_state = False, tailscale
    overlay.mesh.netbird_says = netbird
    session = SimpleNamespace(execute=AsyncMock(return_value=SimpleNamespace(all=list)))

    reply = await vpn_ep.discover_overlay(
        session=session, user=SimpleNamespace(organization_id=uuid4())
    )

    assert (reply["disconnected"], reply["unread"]) == (disconnected, unread)
