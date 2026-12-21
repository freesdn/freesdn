# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense IDS settings and 1:1 NAT in the terms of OPNsense's own models.

The gateway's IDS settings edit posted the API's body (``enabled``,
``ips_mode``, ``settings``) to ``/api/ids/settings/set``, which reads only the
``ids`` key: OPNsense changed nothing and FreeSDN answered "updated". The
reader looked for an ``ips`` flag, ``pattern_matcher`` and ``promiscmode``;
the IDS model (OPNsense core stable/26.7) has a capture ``mode`` (pcap, or
netmap / divert for IPS), ``MPMAlgo`` and ``promisc``, so IPS always read as
off. Interfaces came back as labels, which a write cannot use.

The 1:1 NAT read asked the source NAT controller, so the 1:1 tab showed
outbound NAT rules; 1:1 NAT has its own controller (``one_to_one``) with the
external address in ``external``. Addresses are documentation ranges.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.schemas import IDSSettingsUpdateRequest


def _opnsense() -> tuple[OPNsenseAdapter, AsyncMock]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


def _options(selected: str | list[str], *keys: str) -> dict[str, Any]:
    """An OptionField as OPNsense's ``get`` returns it."""
    chosen = {selected} if isinstance(selected, str) else set(selected)
    return {k: {"value": k.upper() or "Default", "selected": int(k in chosen)} for k in keys}


def _ids_get(mode: str, **general: Any) -> dict[str, Any]:
    return {
        "ids": {
            "general": {
                "enabled": "1",
                "mode": _options(mode, "pcap", "netmap", "divert"),
                "interfaces": _options(["wan", "opt2"], "lan", "wan", "opt2"),
                "MPMAlgo": _options("hs", "", "ac", "ac-ks", "hs"),
                "promisc": "1",
                "homenet": "192.168.0.0/16,10.0.0.0/8",
                **general,
            }
        }
    }


# ─── the body ────────────────────────────────────────────────────────────────


def test_an_ids_edit_goes_under_ids_general_in_opnsense_names() -> None:
    body = IDSSettingsUpdateRequest(
        enabled=True,
        ips_mode=True,
        interfaces=["wan", "opt2"],
        settings={"pattern_matcher": "aho-corasick", "promiscuous_mode": False},
    ).model_dump(exclude_unset=True)
    assert vendor_body("opnsense", "ids_settings", body, partial=True) == {
        "ids": {
            "general": {
                "enabled": "1",
                "mode": "ips",
                "interfaces": "wan,opt2",
                "MPMAlgo": "ac",
                "promisc": "0",
            }
        }
    }


def test_an_ids_edit_sends_only_what_was_sent() -> None:
    body = IDSSettingsUpdateRequest(ips_mode=False).model_dump(exclude_unset=True)
    assert vendor_body("opnsense", "ids_settings", body, partial=True) == {
        "ids": {"general": {"mode": "pcap"}}
    }


@pytest.mark.parametrize(
    ("given", "sent"),
    [
        ({"pattern_matcher": "hyperscan"}, {"MPMAlgo": "hs"}),
        ({"pattern_matcher": "default"}, {"MPMAlgo": ""}),
        ({"pattern_matcher": "ac-ks"}, {"MPMAlgo": "ac-ks"}),
        ({"MPMAlgo": "hs"}, {"MPMAlgo": "hs"}),  # OPNsense's own name, as given
        (
            {"home_networks": ["192.0.2.0/24", "198.51.100.0/24"]},
            {"homenet": "192.0.2.0/24,198.51.100.0/24"},
        ),
        ({"UpdateCron": None}, {"UpdateCron": ""}),
    ],
)
def test_ids_setting_names(given: dict[str, Any], sent: dict[str, Any]) -> None:
    body = vendor_body("opnsense", "ids_settings", {"settings": given}, partial=True)
    assert body == {"ids": {"general": sent}}


# ─── the adapter ─────────────────────────────────────────────────────────────


async def test_the_api_shape_is_refused_not_answered_updated() -> None:
    adapter, api = _opnsense()
    result = await adapter.update_ids_settings({"enabled": True, "ips_mode": True})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert not api.method_calls


@pytest.mark.parametrize(("current", "kept"), [("divert", "divert"), ("pcap", "netmap")])
async def test_ips_keeps_the_firewalls_ips_mode(current: str, kept: str) -> None:
    adapter, api = _opnsense()
    api.get_ids_settings.return_value = _ids_get(current)
    api.update_ids_settings.return_value = {"result": "saved"}
    body = {"ids": {"general": {"enabled": "1", "mode": "ips"}}}
    result = await adapter.update_ids_settings(body)
    assert result.success
    (sent,) = api.update_ids_settings.await_args.args
    assert sent == {"ids": {"general": {"enabled": "1", "mode": kept}}}
    assert body["ids"]["general"]["mode"] == "ips"  # the caller's body is left alone
    api.apply_ids_changes.assert_awaited_once()


async def test_detection_only_needs_no_read() -> None:
    adapter, api = _opnsense()
    api.update_ids_settings.return_value = {"result": "saved"}
    result = await adapter.update_ids_settings({"ids": {"general": {"mode": "pcap"}}})
    assert result.success
    api.get_ids_settings.assert_not_awaited()


@pytest.mark.parametrize(("mode", "ips"), [("pcap", False), ("netmap", True), ("divert", True)])
async def test_the_reader_takes_ips_from_the_capture_mode(mode: str, ips: bool) -> None:
    adapter, api = _opnsense()
    api.get_ids_settings.return_value = _ids_get(mode)
    settings = (await adapter.get_ids_settings()).data
    assert settings["ips_mode"] is ips
    assert settings["interfaces"] == ["wan", "opt2"]  # keys a write can send back
    assert settings["pattern_matcher"] == "hs"
    assert settings["promiscuous_mode"] is True


async def test_the_reader_still_understands_the_old_names() -> None:
    adapter, api = _opnsense()
    api.get_ids_settings.return_value = {
        "ids": {
            "general": {
                "enabled": "1",
                "ips": "1",
                "interfaces": "wan",
                "pattern_matcher": "ac",
                "promiscmode": "1",
            }
        }
    }
    settings = (await adapter.get_ids_settings()).data
    assert (settings["ips_mode"], settings["interfaces"], settings["pattern_matcher"]) == (
        True,
        ["wan"],
        "ac",
    )
    assert settings["promiscuous_mode"] is True


# ─── 1:1 NAT ─────────────────────────────────────────────────────────────────


async def test_one_to_one_nat_reads_its_own_controller() -> None:
    adapter, api = _opnsense()
    api.post.return_value = {
        "rows": [
            {
                "uuid": "o-1",
                "enabled": "1",
                "interface": "wan",
                "%interface": "WAN",
                "type": "binat",
                "%type": "BINAT",
                "external": "203.0.113.10",
                "source_net": "192.168.1.10",
                "destination_net": "any",
                "natreflection": "",
                "description": "web",
                "log": "0",
            }
        ]
    }
    result = await adapter.get_onetoone_nat_rules()
    assert result.success
    path = api.post.await_args.args[0]
    assert path == "/api/firewall/one_to_one/searchRule"
    (rule,) = result.data["onetoone_nat_rules"]
    assert rule["type"] == "binat"
    assert (rule["external"], rule["internal"], rule["destination"]) == (
        "203.0.113.10",
        "192.168.1.10",
        "any",
    )
    assert "target" not in rule  # a source NAT field


# ─── the service ─────────────────────────────────────────────────────────────


class _Adapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str):
        async def call(*args: Any) -> Any:
            self.calls.append((name, args))
            return SimpleNamespace(success=True, data={}, error=None, message="ok")

        return call


@pytest.mark.parametrize("vendor", ["opnsense", "pfsense"])
async def test_the_service_sends_the_vendor_body(monkeypatch, vendor: str) -> None:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    adapter = _Adapter()
    gateway = SimpleNamespace(id=uuid4(), vendor=vendor)
    body = {"enabled": False}

    async def gateway_write(*_a: Any, payload: dict[str, Any], perform, **_kw: Any) -> Any:
        assert payload == body  # staged and audited in the API's shape
        return await perform(gateway, adapter)

    monkeypatch.setattr(service, "_gateway_write", gateway_write)
    monkeypatch.setattr(service, "_write_result", lambda result: result)
    await service.update_live_ids_settings(uuid4(), uuid4(), body)
    ((name, (sent,)),) = adapter.calls
    assert name == "update_ids_settings"
    if vendor == "opnsense":
        assert sent == {"ids": {"general": {"enabled": "0"}}}
    else:
        assert sent == body and sent is not body
