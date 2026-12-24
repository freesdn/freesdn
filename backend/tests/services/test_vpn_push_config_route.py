# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""``POST /vpn/tunnels/{id}/push-config/{side}`` pushes what ``generate-keys`` made.

The route called ``adapter.configure_wireguard``, which no adapter has and the base
adapter does not stub, so it answered "does not support configure_wireguard()" for
every gateway (found 2026-12-06). And what ``generate-keys`` stores (an encrypted
private key, the other side's public key and endpoint, the networks behind it) was
not a shape any adapter's ``push_vpn_config`` read. Now the route takes the same
gateway and push as the tunnel routes, the private key decrypted, and OPNsense
turns that shape into an instance and a peer tied to it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

import app.services.device_writes as device_writes
from app.adapters.base import AdapterResult
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.wireguard_link import wireguard_public_key
from app.core.crypto import is_encrypted
from app.services import adapter_factory, adapter_opnsense_firewall
from app.services.vpn_key_exchange import VPNKeyExchangeService
from app.services.vpn_orchestration import push_payload


class _Result:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar_one_or_none(self) -> Any:
        return self._value


def _tunnel() -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_a_id=uuid4(),
        site_b_id=uuid4(),
        gateway_a_device_id=uuid4(),
        gateway_b_device_id=uuid4(),
        config_a={},
        config_b={},
        status="pending",
        error_message=None,
    )


@pytest.fixture(autouse=True)
def _stand_in_db_has_no_ledger(monkeypatch):
    """This file's database is a stand-in: the re-check right before a side is
    written is tested on a real database (``tests/services/test_change_groups.py``)."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    async def _still(self, *_args: Any) -> str | None:
        return None

    async def _elsewhere(self, *_args: Any) -> str | None:
        return None

    async def _settled(self, *_args: Any) -> set[str | None]:
        return set()

    async def _free(self, *_args: Any, **_kwargs: Any) -> set[Any]:
        return set()

    monkeypatch.setattr(VPNOrchestrationService, "_side_moved", _still)
    # No earlier write to a side is unsettled: the push's hold on one is tested on a real
    # database (tests/api/test_refused_deletes_keep_the_record.py).
    monkeypatch.setattr(VPNOrchestrationService, "unsettled_sides", _settled)
    # Nor does another tunnel's write hold the gateway: read on a real database
    # (tests/services/test_change_groups.py).
    monkeypatch.setattr(VPNOrchestrationService, "gateways_held_by_others", _free)
    # Nor do staged firewall rules wait there: read on a real database
    # (tests/services/test_vpn_writes_wait_for_tunnel_hold.py).
    monkeypatch.setattr(adapter_opnsense_firewall, "why_rules_wait", _still)
    # Its one gateway answers every device read: the other side is told apart on a real
    # database (tests/api/test_refused_deletes_keep_the_record.py).
    monkeypatch.setattr(VPNOrchestrationService, "other_side_identity", _elsewhere)

    async def _nothing_left(self, *_args: Any) -> bool:
        return False

    # Nor did the other side leave a write on this hardware: read on a real database
    # (tests/services/test_change_groups.py).
    monkeypatch.setattr(VPNOrchestrationService, "other_side_left_on", _nothing_left)


def _device(gw_id: Any, kind: str = "opnsense") -> Any:
    # The gateway and its controller on one site: a side whose controller is on
    # another site is not written (``side_controller``).
    site_id = uuid4()
    ctrl = SimpleNamespace(
        site_id=site_id,
        controller_type=kind,
        host="192.0.2.1",
        username="key",
        password="secret",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )
    return SimpleNamespace(
        id=gw_id,
        name="branch-fw",
        mac_address="aa:bb:cc:dd:ee:ff",
        controller=ctrl,
        controller_id=uuid4(),
        site_id=site_id,
    )


def _opnsense() -> tuple[OPNsenseAdapter, AsyncMock]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.add_wireguard_peer.return_value = {"result": "saved", "uuid": "p-1"}
    api.add_wireguard_server.return_value = {"result": "saved", "uuid": "s-1"}
    # Nothing of this tunnel is on the box yet: the searches a push runs first (to
    # remove an earlier side of it) answer as OPNsense does, with no rows.
    api.get_wireguard_peers.return_value = {"rows": [], "total": 0, "current": 1, "rowCount": -1}
    api.get_wireguard_servers.return_value = {"rows": [], "total": 0, "current": 1, "rowCount": -1}
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A service whose tunnel, gateway and staging are in memory."""
    tunnel = _tunnel()
    db = SimpleNamespace(flush=AsyncMock(), execute=AsyncMock())
    svc = VPNKeyExchangeService(db)  # type: ignore[arg-type]
    monkeypatch.setattr(svc, "_load_tunnel", AsyncMock(return_value=tunnel))
    monkeypatch.setattr(svc, "_resolve_site_subnets", AsyncMock(return_value=["10.20.0.0/24"]))
    staged: list[dict[str, Any]] = []

    async def _staging(_db: Any, **kw: Any) -> Any:
        staged.append(kw)
        return await kw["perform"]()

    monkeypatch.setattr(device_writes, "write_through_staging", _staging)
    svc.tunnel, svc.staged = tunnel, staged
    return svc


def _gateway(
    svc: Any, adapter: Any, monkeypatch: pytest.MonkeyPatch, kind: str = "opnsense"
) -> Any:
    device = _device(svc.tunnel.gateway_a_device_id, kind)
    # At side a's site, as the tunnel names it.
    device.site_id = device.controller.site_id = svc.tunnel.site_a_id
    svc.db.execute = AsyncMock(return_value=_Result(device))
    monkeypatch.setattr(adapter_factory, "get_adapter", lambda *_a, **_k: adapter)
    return device


@pytest.mark.parametrize("far", ["198.51.100.2", "2001:db8::7", "[2001:db8::7]"])
async def test_generated_keys_reach_opnsense_as_a_working_pair(
    service: Any, monkeypatch: pytest.MonkeyPatch, far: str
) -> None:
    """E884: an IPv6 endpoint without brackets went out as 2001:db8::7:51821, another address
    and no port."""
    summary = await service.generate_s2s_wireguard_config(
        tunnel_id=service.tunnel.id,
        org_id=service.tunnel.organization_id,
        site_a_endpoint="198.51.100.1",
        site_b_endpoint=far,
    )
    assert is_encrypted(service.tunnel.config_a["private_key"])  # stored encrypted
    adapter, api = _opnsense()
    _gateway(service, adapter, monkeypatch)

    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )

    assert answer["success"], answer
    (server,) = api.add_wireguard_server.await_args.args
    (peer,) = api.add_wireguard_peer.await_args.args
    # Side a's instance holds side a's own key (decrypted), whose public half is
    # what side b was given as its peer; side a's peer is side b.
    assert not is_encrypted(server["privkey"])
    assert wireguard_public_key(server["privkey"]) == summary["site_a"]["public_key"]
    assert server["pubkey"] == service.tunnel.config_b["peer_public_key"]
    assert peer["pubkey"] == summary["site_b"]["public_key"]
    assert (peer["serveraddress"], peer["serverport"]) == (far.strip("[]"), "51821")
    assert server["port"] == "51820" and peer["servers"] == "s-1"
    assert peer["tunneladdress"] == "10.20.0.0/24"
    # The ledger row keeps the stored (encrypted) config, never the decrypted key.
    [staged] = service.staged
    assert staged["feature"] == "vpn.s2s.wireguard"
    assert server["privkey"] not in repr(staged["payload"])
    assert server["privkey"] not in repr(answer)


async def test_a_push_asks_the_gateway_which_staged_rules_run_already(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E503: a staged rule that a restart of the firewall had loaded still counted as
    waiting for a tunnel's push, which was refused for good."""
    asked: list[Any] = []

    async def _waits(_db: Any, _record: Any, _feature: str, client: Any) -> None:
        asked.append(client)

    monkeypatch.setattr(adapter_opnsense_firewall, "why_rules_wait", _waits)
    await service.generate_s2s_wireguard_config(
        tunnel_id=service.tunnel.id,
        org_id=service.tunnel.organization_id,
        site_a_endpoint="198.51.100.1",
        site_b_endpoint="198.51.100.2",
    )
    adapter, api = _opnsense()
    _gateway(service, adapter, monkeypatch)

    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )

    assert answer["success"], answer
    assert asked and all(client is api for client in asked)


async def test_a_gateway_that_cannot_take_a_tunnel_says_so(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.adapters.unifi.adapter import UniFiAdapter

    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}
    adapter = UniFiAdapter(host="192.0.2.1", username="u", password="p")
    _gateway(service, adapter, monkeypatch, kind="unifi")
    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )
    assert answer == {
        "success": False,
        "message": "A unifi gateway cannot receive a site-to-site tunnel from FreeSDN",
        "device_id": str(service.tunnel.gateway_a_device_id),
    }
    assert service.staged == []


@pytest.mark.parametrize("stored", ["openvpn", "OpenVPN", "ipsec"])
async def test_a_side_stored_as_another_vpn_type_is_not_pushed(
    service: Any, monkeypatch: pytest.MonkeyPatch, stored: str
) -> None:
    """The stored type came after the route's own, so an OpenVPN side was pushed as
    OpenVPN by the WireGuard route (G10-13)."""
    service.tunnel.config_a = {"vpn_type": stored, "private_key": "x", "peer_public_key": "y"}
    adapter, api = _opnsense()
    _gateway(service, adapter, monkeypatch)
    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )
    assert answer["success"] is False
    assert "pushes WireGuard only; nothing was pushed" in answer["message"]
    assert service.staged == []
    api.add_wireguard_server.assert_not_awaited()


async def test_a_tunnel_whose_template_is_openvpn_is_not_pushed(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    service.tunnel.template_id = uuid4()
    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}
    adapter, _api = _opnsense()
    _gateway(service, adapter, monkeypatch)
    # The template's type is read first; the gateway lookup after it.
    device = (await service.db.execute()).scalar_one_or_none()
    service.db.execute = AsyncMock(side_effect=[_Result("openvpn"), _Result(device)])
    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )
    assert answer["success"] is False and "openvpn" in answer["message"]
    assert service.staged == []


async def test_what_is_sent_is_always_wireguard(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    service.tunnel.config_a = {"vpn_type": "WireGuard", "private_key": "x", "peer_public_key": "y"}
    sent: list[dict[str, Any]] = []

    class _Taking:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def push_vpn_config(self, _mac: str, config: Any) -> AdapterResult:
            sent.append(config)
            return AdapterResult.ok({"ok": True})

    _gateway(service, _Taking(), monkeypatch)
    await service.push_config_to_gateway(service.tunnel.id, service.tunnel.organization_id, "a")
    assert [c["vpn_type"] for c in sent] == ["wireguard"]


async def test_the_gateways_refusal_is_the_answer(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}

    class _Refusing:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def push_vpn_config(self, _mac: str, _config: Any) -> AdapterResult:
            return AdapterResult.fail("WireGuard is switched off on this OPNsense")

    _gateway(service, _Refusing(), monkeypatch)
    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )
    assert answer["success"] is False
    assert answer["message"] == "WireGuard is switched off on this OPNsense"


async def test_read_only_mode_refuses_before_the_gateway(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}
    adapter, api = _opnsense()
    _gateway(service, adapter, monkeypatch)

    async def _refuse(_db: Any, **_kw: Any) -> Any:
        raise HTTPException(403, detail="Read-only mode is on: nothing was written")

    monkeypatch.setattr(device_writes, "write_through_staging", _refuse)
    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )
    assert answer["message"] == "Read-only mode is on: nothing was written"
    api.add_wireguard_peer.assert_not_awaited()


def test_the_payload_decrypts_the_key_and_names_the_tunnel() -> None:
    from app.core.crypto import encrypt_credential

    stored = {"private_key": encrypt_credential("plain-key"), "listen_port": 51820}
    assert push_payload(stored, "t-1") == {
        "private_key": "plain-key",
        "listen_port": 51820,
        "tunnel_id": "t-1",
    }
    assert is_encrypted(stored["private_key"])  # the stored config is left alone
    assert push_payload({"server": {}}, "t-1") == {"server": {}, "tunnel_id": "t-1"}


async def test_another_tunnels_unsettled_write_holds_the_one_side_push(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """another tunnel's write to this gateway has no
    settled outcome (a WireGuard server it saved, left unapplied): this push's apply
    would put it in effect. Nothing is sent; the gateway is named by its controller,
    as the ledger rows name it, and by its hardware."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}
    adapter, api = _opnsense()
    device = _gateway(service, adapter, monkeypatch)
    asked: list[Any] = []

    async def _held(
        self: Any, tunnel: Any, gateways: list[Any], *, sent_only: bool = False
    ) -> set[Any]:
        asked.append((tunnel.id, list(gateways)))
        return {device.controller_id}

    monkeypatch.setattr(VPNOrchestrationService, "gateways_held_by_others", _held)

    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )

    assert answer["success"] is False
    assert "another tunnel's earlier write to this gateway" in answer["message"]
    assert answer["message"].endswith("; nothing was pushed")
    from app.services.vpn_orchestration import normalize_identity

    box = normalize_identity("opnsense|192.0.2.1|443")
    assert asked == [(service.tunnel.id, [(device.controller_id, box)])]
    assert service.staged == []
    api.add_wireguard_server.assert_not_awaited()
    api.add_wireguard_peer.assert_not_awaited()


async def test_another_tunnels_write_after_the_check_holds_the_push_when_it_is_sent(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """the gateway was free when this push was checked;
    another tunnel's write to it was left unsettled before this one reached the device.
    The hold is looked at again right before the push is sent, and nothing is."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}
    adapter, api = _opnsense()
    device = _gateway(service, adapter, monkeypatch)

    async def _held_once_sent(
        self: Any, tunnel: Any, gateways: list[Any], *, sent_only: bool = False
    ) -> set[Any]:
        return {device.controller_id} if sent_only else set()

    monkeypatch.setattr(VPNOrchestrationService, "gateways_held_by_others", _held_once_sent)

    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )

    assert answer["success"] is False
    assert "another tunnel's earlier write to this gateway" in answer["message"]
    api.add_wireguard_server.assert_not_awaited()
    api.add_wireguard_peer.assert_not_awaited()


# ── gate 10, ──────────────────────────────


@pytest.mark.parametrize("when", ["when checked", "when sent"])
async def test_the_other_side_s_write_on_this_hardware_holds_the_one_side_push(
    service: Any, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    """the other side was pushed to this gateway's
    hardware before its own gateway was pointed elsewhere (or has an unsettled write
    there): this push would replace what it left. Nothing is staged or sent; looked at
    when the push is checked and again right before it is sent."""
    from app.services.vpn_key_exchange import OTHER_SIDE_LEFT_HERE
    from app.services.vpn_orchestration import VPNOrchestrationService, normalize_identity

    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}
    adapter, api = _opnsense()
    _gateway(service, adapter, monkeypatch)
    asked: list[Any] = []

    async def _left(self: Any, tunnel: Any, side: str, identity: Any) -> bool:
        asked.append((side, identity))
        return when == "when checked" or len(asked) > 1

    monkeypatch.setattr(VPNOrchestrationService, "other_side_left_on", _left)

    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )

    assert answer["success"] is False
    assert OTHER_SIDE_LEFT_HERE in answer["message"]
    assert asked[0] == ("a", normalize_identity("opnsense|192.0.2.1|443"))
    if when == "when checked":
        assert service.staged == []
    api.add_wireguard_server.assert_not_awaited()
    api.add_wireguard_peer.assert_not_awaited()


async def test_a_gateway_moved_to_another_site_is_not_sent_the_tunnel(
    service: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """side a's gateway moved to another site, its device
    and controller in step, before the push was planned. Side a's configuration is not
    sent to that site's gateway."""
    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}
    adapter, api = _opnsense()
    device = _gateway(service, adapter, monkeypatch)
    device.site_id = device.controller.site_id = uuid4()  # moved, in step

    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )

    assert not answer["success"]
    assert "no longer at the tunnel's site" in answer["message"]
    assert service.staged == []
    api.add_wireguard_server.assert_not_awaited()


def test_the_payload_notes_the_key_it_opened_for_the_answers_mask() -> None:
    """the key is opened only for the push, so
    the staged change's stored copy holds it sealed and the mask of the gateway's
    answer did not know it. The apply that runs the push collects it."""
    from app.core.crypto import encrypt_credential
    from app.core.redaction import collecting_sent_secrets

    with collecting_sent_secrets() as opened:
        push_payload({"private_key": encrypt_credential("plain-key-0123")}, "t-1")
    assert opened == {"plain-key-0123"}
    # Outside an apply nothing is collected, and nothing fails.
    assert push_payload({"private_key": "plain"}, "t-1")["private_key"] == "plain"


#: An address with a login, as a transport error's text can hold one.
_ADDRESS = "https://admin:not-shown@198.51.100.9/api"


def _lost_answer(how: str) -> BaseException:
    from app.adapters.exceptions import AdapterOutcomeUnknownError, mark_outcome_unknown

    if how == "partly made":
        # Staging raises a failed result with an unsettled code as this, its text the
        # gateway's own warning.
        return AdapterOutcomeUnknownError("the instance was made and its peer was not")
    lost: BaseException = (
        HTTPException(502, detail="the apply's outcome is unknown")
        if how == "applier"
        else httpx.ReadTimeout(_ADDRESS)
    )
    mark_outcome_unknown(lost)
    return lost


@pytest.mark.parametrize(
    ("how", "message"),
    [
        ("partly made", "the instance was made and its peer was not"),
        ("applier", "the apply's outcome is unknown"),
        ("transport", "the config may have been pushed"),
    ],
)
async def test_a_push_whose_outcome_is_unknown_says_so_and_is_kept_as_maybe_pushed(
    service: Any, monkeypatch: pytest.MonkeyPatch, how: str, message: str
) -> None:
    """12-18 a push the gateway said was partly made is raised to this caller
    now, and the catch-all answered "Error pushing config to gateway device" in place of
    the gateway's own warning; an applier's error over a lost answer was read as a
    refusal made before the gateway was asked. Each says the push may be on the box,
    never a transport error's text, and the side is kept as maybe pushed."""
    from app.services.vpn_orchestration import pushed_identities

    service.tunnel.config_a = {"private_key": "x", "peer_public_key": "y"}
    adapter, _api = _opnsense()
    _gateway(service, adapter, monkeypatch)

    async def _lost(_db: Any, **_kw: Any) -> Any:
        raise _lost_answer(how)

    monkeypatch.setattr(device_writes, "write_through_staging", _lost)
    answer = await service.push_config_to_gateway(
        service.tunnel.id, service.tunnel.organization_id, "a"
    )

    assert answer["success"] is False
    assert message in answer["message"] and "not-shown" not in answer["message"]
    assert pushed_identities(service.tunnel.config_a)
