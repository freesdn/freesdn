# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Staged pfSense deletes carry a stable key, never a list position.

pfSense REST API v2 ids are positions in a config array that shift whenever an
earlier object goes away, and a staged delete runs long after it was staged.
DHCP static mappings are deleted by MAC (+ interface), DNS host overrides by
host + domain, port forwards by their fields. Each key is checked when the
delete is staged (stage_change) and again when the stored row is applied
(build_applier), and reaches the pfSense client unchanged.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.validation import validate_id
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_opnsense_dhcp import GatewayOpnsenseDhcpService
from app.services.adapter_pfsense_dhcp import GatewayPfsenseDhcpService
from app.services.adapter_pfsense_dns import GatewayPfsenseDnsService
from app.services.adapter_pfsense_keys import (
    host_override_key,
    host_override_label,
    port_forward_key,
    static_mapping_key,
)
from app.services.adapter_pfsense_nat import GatewayPfsenseNatService
from app.services.adapter_staging import AdapterStagingService, _validate_url_path_payload_keys

MAC = "aa:bb:cc:dd:ee:01"
#: What a delete is for, as the box has it when the delete is staged (E1598).
ON_THE_BOX = {"descr": "as it was"}


@pytest.fixture
def staged(monkeypatch) -> list[dict[str, Any]]:
    """Capture what the shared ``GatewayServiceBase.stage_change`` hands the
    staging chokepoint (``AdapterStagingService.stage_change``), after the
    vendor's ``prepare_staged_change`` hook ran. Nothing is written."""
    calls: list[dict[str, Any]] = []

    async def fake_resolve(self, controller_id: Any, organization_id: Any) -> Any:
        calls.append({"resolved": controller_id})
        return SimpleNamespace(id=controller_id, controller_type=self.SUPPORTED_CONTROLLER_TYPE)

    async def fake_stage_change(self, **kwargs: Any) -> Any:
        calls.append(kwargs)
        return SimpleNamespace(**kwargs)

    async def fake_client(self, *_a: Any, **_kw: Any) -> Any:
        client = MagicMock()
        for read in ("dhcp_static_mapping", "dns_host_override", "port_forward"):
            setattr(client, f"get_{read}", AsyncMock(return_value={"id": 3, **ON_THE_BOX}))
        return client

    monkeypatch.setattr(GatewayServiceBase, "_resolve_controller_or_gateway", fake_resolve)
    monkeypatch.setattr(GatewayServiceBase, "_get_client", fake_client)
    monkeypatch.setattr(AdapterStagingService, "stage_change", fake_stage_change)
    return calls


def _stored(staged: list[dict[str, Any]]) -> dict[str, Any]:
    """The change as it is stored, without the object noted beside its key."""
    (row,) = [c for c in staged if "feature" in c]
    if "_opened" not in row["payload"]:
        return row
    key = {k: v for k, v in row["payload"].items() if k != "_opened"}
    assert row["payload"]["_opened"] == ON_THE_BOX  # its list position is not noted
    return {**row, "payload": key}


async def _stage(svc_cls, feature, operation, payload, target_id=None):
    return await svc_cls(MagicMock()).stage_change(
        feature=feature,
        operation=operation,
        payload=payload,
        controller_id=uuid4(),
        organization_id=uuid4(),
        site_id=None,
        target_id=target_id,
    )


def _service(svc_cls, *methods: str):
    svc = svc_cls(MagicMock())
    client = MagicMock()
    for name in methods:
        setattr(client, name, AsyncMock(return_value={"ok": True}))

    async def _resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _get_client(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    svc._get_client = _get_client  # type: ignore[method-assign]
    return svc, client


def _change(feature: str, operation: str, *, target_id=None, payload=None) -> SimpleNamespace:
    return SimpleNamespace(
        feature=feature,
        operation=operation,
        payload=payload if payload is not None else {},
        target_id=target_id,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )


async def _apply(svc, change):
    return await svc.build_applier(change)(change)


def _stored_row_passes_staging(target_id: str | None, payload: dict[str, Any]) -> None:
    """The shape a service stores also passes the shared staging validators."""
    if target_id is not None:
        validate_id(target_id, label="target_id")
    _validate_url_path_payload_keys(payload)


# ── key helpers ─────────────────────────────────────────────────────────


class TestStaticMappingKey:
    @pytest.mark.parametrize(
        ("target_id", "payload", "expected"),
        [
            ("AA-BB-CC-DD-EE-01", {"interface": "lan"}, (MAC, "lan")),
            (None, {"mac": "AA:BB:CC:DD:EE:01", "parent_id": "opt1"}, (MAC, "opt1")),
            (MAC, {"mac": MAC.upper()}, (MAC, None)),
            (MAC, None, (MAC, None)),
            (MAC, {"interface": "lan", "parent_id": "LAN"}, (MAC, "lan")),
        ],
    )
    def test_accepts_a_mac(self, target_id, payload, expected):
        assert static_mapping_key(target_id, payload) == expected

    @pytest.mark.parametrize(
        ("target_id", "payload"),
        [
            ("3", {}),
            (3, {}),
            (None, {}),
            (None, {"interface": "lan"}),
            (MAC, {"id": 3}),
            (MAC, {"mac": "aa:bb:cc:dd:ee:02"}),
            (MAC, {"interface": "lan", "parent_id": "opt1"}),
            (MAC, {"interface": "../lan"}),
            (MAC, {"interface": 1}),
            (MAC, {"hostname": "printer"}),
            (MAC, ["not", "an", "object"]),
        ],
    )
    def test_refuses_anything_else(self, target_id, payload):
        with pytest.raises(HTTPException) as exc:
            static_mapping_key(target_id, payload)
        assert exc.value.status_code == 400


class TestHostOverrideKey:
    def test_accepts_host_and_domain(self):
        assert host_override_key(None, {"host": "www", "domain": "example.com"}) == (
            "www",
            "example.com",
        )
        assert host_override_key("WWW.example.com", {"host": "www", "domain": "example.com"})
        assert host_override_key("example.com", {"host": "", "domain": "example.com"}) == (
            "",
            "example.com",
        )
        assert host_override_label("", "example.com") == "example.com"
        assert host_override_label("www", "example.com") == "www.example.com"

    @pytest.mark.parametrize(
        ("target_id", "payload"),
        [
            ("4", {"host": "www", "domain": "example.com"}),
            (4, {"host": "www", "domain": "example.com"}),
            ("mail.example.com", {"host": "www", "domain": "example.com"}),
            (None, {"host": "www"}),
            (None, {"domain": "example.com"}),
            (None, {"host": "www", "domain": ""}),
            (None, {"host": "www", "domain": "example.com", "id": 4}),
            (None, {"host": "www", "domain": "example.com", "ip": ["10.0.0.1"]}),
            (None, {"host": "w w", "domain": "example.com"}),
            (None, {"host": "www", "domain": "example..com"}),
            (None, {"host": "www", "domain": "a" * 254}),
            ("4", {}),
        ],
    )
    def test_refuses_anything_else(self, target_id, payload):
        with pytest.raises(HTTPException) as exc:
            host_override_key(target_id, payload)
        assert exc.value.status_code == 400


class TestPortForwardKey:
    def test_accepts_interface_and_one_more_field(self):
        key = port_forward_key(
            "web-forward",
            {
                "interface": " wan ",
                "protocol": "tcp",
                "destination_port": "443",
                "local_port": 443,
                "disabled": False,
                "source_port": None,
            },
        )
        assert key == {
            "interface": "wan",
            "protocol": "tcp",
            "destination_port": "443",
            "local_port": 443,
            "disabled": False,
            "source_port": None,
        }

    @pytest.mark.parametrize(
        ("target_id", "payload"),
        [
            (None, {"interface": "wan"}),
            (None, {"protocol": "tcp", "destination_port": "443"}),
            ("7", {"interface": "wan", "destination_port": "443"}),
            (7, {"interface": "wan", "destination_port": "443"}),
            (None, {"interface": "wan", "destination_port": "443", "id": 7}),
            (None, {"interface": "wan", "natreflection": "enable"}),
            (None, {"interface": "wan", "destination": {"network": "wanip"}}),
            (None, {"interface": "wan", "descr": "x" * 256}),
            (None, {"interface": "../wan", "destination_port": "443"}),
            (None, None),
        ],
    )
    def test_refuses_anything_else(self, target_id, payload):
        with pytest.raises(HTTPException) as exc:
            port_forward_key(target_id, payload)
        assert exc.value.status_code == 400


# ── stage_change: the key is normalized and stored, a position refused ──


class TestDhcpStaging:
    async def test_delete_is_stored_as_mac_and_interface(self, staged):
        await _stage(
            GatewayPfsenseDhcpService,
            "pfsense.dhcp.static_mapping",
            "delete",
            {"interface": "lan"},
            target_id="AA-BB-CC-DD-EE-01",
        )
        assert _stored(staged)["target_id"] == MAC
        assert _stored(staged)["payload"] == {"interface": "lan"}
        _stored_row_passes_staging(_stored(staged)["target_id"], _stored(staged)["payload"])

    async def test_mac_from_payload_without_interface(self, staged):
        await _stage(
            GatewayPfsenseDhcpService,
            "pfsense.dhcp.static_mapping",
            "delete",
            {"mac": MAC},
        )
        assert _stored(staged)["target_id"] == MAC and _stored(staged)["payload"] == {}

    @pytest.mark.parametrize("target_id", ["2", None])
    async def test_position_or_nothing_is_refused_before_staging(self, staged, target_id):
        with pytest.raises(HTTPException) as exc:
            await _stage(
                GatewayPfsenseDhcpService,
                "pfsense.dhcp.static_mapping",
                "delete",
                {"interface": "lan"},
                target_id=target_id,
            )
        assert exc.value.status_code == 400
        assert staged == []

    async def test_create_passes_through(self, staged):
        payload = {"parent_id": "lan", "mac": MAC, "ipaddr": "10.0.0.5"}
        await _stage(GatewayPfsenseDhcpService, "pfsense.dhcp.static_mapping", "create", payload)
        assert _stored(staged)["payload"] == payload and _stored(staged)["target_id"] is None


class TestDnsStaging:
    async def test_delete_is_stored_as_host_and_domain(self, staged):
        await _stage(
            GatewayPfsenseDnsService,
            "pfsense.dns.override",
            "delete",
            {"host": " www ", "domain": "example.com"},
        )
        assert _stored(staged)["payload"] == {"host": "www", "domain": "example.com"}
        assert _stored(staged)["target_id"] == "www.example.com"
        _stored_row_passes_staging(_stored(staged)["target_id"], _stored(staged)["payload"])

    async def test_long_name_keeps_no_label(self, staged):
        domain = "d" * 70 + ".example.com"
        await _stage(
            GatewayPfsenseDnsService,
            "pfsense.dns.override",
            "delete",
            {"host": "www", "domain": domain},
        )
        assert _stored(staged)["target_id"] is None
        assert _stored(staged)["payload"] == {"host": "www", "domain": domain}

    async def test_position_is_refused_before_staging(self, staged):
        with pytest.raises(HTTPException) as exc:
            await _stage(
                GatewayPfsenseDnsService,
                "pfsense.dns.override",
                "delete",
                {"host": "www", "domain": "example.com"},
                target_id="3",
            )
        assert exc.value.status_code == 400
        assert staged == []


class TestNatStaging:
    async def test_delete_is_stored_as_its_fields(self, staged):
        await _stage(
            GatewayPfsenseNatService,
            "pfsense.nat.port_forward",
            "delete",
            {"interface": "wan", "protocol": "tcp", "destination_port": "443"},
            target_id="web-forward",
        )
        assert _stored(staged)["payload"] == {
            "interface": "wan",
            "protocol": "tcp",
            "destination_port": "443",
        }
        assert _stored(staged)["target_id"] == "web-forward"
        _stored_row_passes_staging(_stored(staged)["target_id"], _stored(staged)["payload"])

    @pytest.mark.parametrize(
        ("target_id", "payload"),
        [("5", {"interface": "wan", "destination_port": "443"}), (None, {"interface": "wan"})],
    )
    async def test_position_or_thin_key_is_refused(self, staged, target_id, payload):
        with pytest.raises(HTTPException) as exc:
            await _stage(
                GatewayPfsenseNatService,
                "pfsense.nat.port_forward",
                "delete",
                payload,
                target_id=target_id,
            )
        assert exc.value.status_code == 400
        assert staged == []


class TestOtherAdaptersUnaffected:
    def test_the_default_hook_stores_the_change_as_given(self):
        svc = GatewayOpnsenseDhcpService(MagicMock())
        payload = {"id": 3}
        assert svc.prepare_staged_change(
            feature="opnsense.dhcp.static_mapping",
            operation="delete",
            payload=payload,
            target_id="3",
        ) == (payload, "3")

    async def test_an_opnsense_delete_still_stages_by_its_id(self, staged):
        await _stage(
            GatewayOpnsenseDhcpService,
            "opnsense.dhcp.static_mapping",
            "delete",
            {},
            target_id="0b5e0b3c-uuid",
        )
        assert _stored(staged)["target_id"] == "0b5e0b3c-uuid"

    # Changes the applier takes (since 2026-12-10 a pair outside the apply table is
    # refused when staged: ``pfsense.dns.apply`` as ``update`` and ``pfsense.nat.outbound``
    # could only fail at apply).
    @pytest.mark.parametrize(
        ("svc_cls", "feature", "operation"),
        [
            (GatewayPfsenseDhcpService, "pfsense.dhcp.server", "update"),
            (GatewayPfsenseDnsService, "pfsense.dns.apply", "create"),
            (GatewayPfsenseNatService, "pfsense.nat.port_forward", "create"),
        ],
    )
    def test_other_pfsense_features_pass_through(self, svc_cls, feature, operation):
        payload = {"enable": True}
        assert svc_cls(MagicMock()).prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id="lan"
        ) == (payload, "lan")


# ── apply: the stored key reaches the client; a legacy position row fails ──


class TestApplierPassesTheKey:
    async def test_static_mapping_delete(self):
        svc, client = _service(GatewayPfsenseDhcpService, "delete_dhcp_static_mapping")
        await _apply(
            svc,
            _change(
                "pfsense.dhcp.static_mapping",
                "delete",
                target_id=MAC,
                payload={"interface": "lan"},
            ),
        )
        client.delete_dhcp_static_mapping.assert_awaited_once_with(MAC, interface="lan", force=True)

    async def test_static_mapping_delete_without_interface(self):
        svc, client = _service(GatewayPfsenseDhcpService, "delete_dhcp_static_mapping")
        await _apply(svc, _change("pfsense.dhcp.static_mapping", "delete", target_id=MAC))
        client.delete_dhcp_static_mapping.assert_awaited_once_with(MAC, interface=None, force=True)

    async def test_host_override_delete(self):
        svc, client = _service(GatewayPfsenseDnsService, "delete_dns_host_override")
        await _apply(
            svc,
            _change(
                "pfsense.dns.override",
                "delete",
                target_id="www.example.com",
                payload={"host": "www", "domain": "example.com"},
            ),
        )
        client.delete_dns_host_override.assert_awaited_once_with(
            {"host": "www", "domain": "example.com"}, force=True
        )

    async def test_port_forward_delete(self):
        svc, client = _service(GatewayPfsenseNatService, "delete_port_forward")
        key = {"interface": "wan", "protocol": "tcp", "destination_port": "443"}
        await _apply(svc, _change("pfsense.nat.port_forward", "delete", payload=dict(key)))
        client.delete_port_forward.assert_awaited_once_with(key, force=True)

    @pytest.mark.parametrize(
        ("svc_cls", "method", "feature"),
        [
            (
                GatewayPfsenseDhcpService,
                "delete_dhcp_static_mapping",
                "pfsense.dhcp.static_mapping",
            ),
            (GatewayPfsenseDnsService, "delete_dns_host_override", "pfsense.dns.override"),
            (GatewayPfsenseNatService, "delete_port_forward", "pfsense.nat.port_forward"),
        ],
    )
    async def test_legacy_position_row_never_reaches_the_client(self, svc_cls, method, feature):
        """A row staged before the stable-key change (target_id = a number,
        empty payload) fails at apply with 400 and writes nothing."""
        svc, client = _service(svc_cls, method)
        with pytest.raises(HTTPException) as exc:
            await _apply(svc, _change(feature, "delete", target_id="2", payload={}))
        assert exc.value.status_code == 400
        getattr(client, method).assert_not_awaited()
