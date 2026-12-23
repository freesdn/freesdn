# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Grandstream P48 is the account's outbound proxy, never the SIP port.

Found on the 27.01 lab GXP2170 (firmware 1.0.11.106, 2026-12-09): FreeSDN's SIP push
wrote ``"P48": "5060"``, taking P48 for the SIP server port. The phone names P48
``account.1.sip.outboundProxy.1.address``, so it sent its REGISTER to a proxy host named
"5060" and never registered. The provisioning file and the provisioner made the same
mistake for a non-default port, and put the outbound proxy in P2327, which has no alias
on that firmware. The port now goes into P47 as ``host:port``; P48 carries a real proxy
only; the push clears a port it finds in P48 (FreeSDN's own old write).
"""

from __future__ import annotations

import re
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.grandstream.constants import (
    P_OUTBOUND_PROXY,
    P_SIP_SERVER,
    sip_server_value,
)
from app.adapters.grandstream.models import SIPAccountConfig
from app.adapters.grandstream.provisioner import GrandstreamProvisioner
from app.modules.voip.provisioning import ProvisioningService


def test_the_p_values_are_the_phone_s_own() -> None:
    assert (P_SIP_SERVER, P_OUTBOUND_PROXY) == ("P47", "P48")


@pytest.mark.parametrize(
    ("host", "port", "expected"),
    [
        ("10.250.0.16", 5060, "10.250.0.16"),
        ("10.250.0.16", None, "10.250.0.16"),
        ("pbx.lab", 5070, "pbx.lab:5070"),
        ("fd00::16", 5070, "[fd00::16]:5070"),
    ],
)
def test_p47_carries_the_port_only_when_it_is_not_5060(
    host: str, port: int | None, expected: str
) -> None:
    assert sip_server_value(host, port) == expected


@pytest.mark.parametrize(("port", "server"), [(5060, "pbx.lab"), (5070, "pbx.lab:5070")])
def test_the_provisioner_never_puts_a_port_in_p48(port: int, server: str) -> None:
    account = SIPAccountConfig(sip_server="pbx.lab", sip_server_port=port, sip_user_id="7920")
    p = GrandstreamProvisioner()._account_to_p_values(account)
    assert p["P47"] == server and "P48" not in p


def test_the_provisioner_writes_a_real_outbound_proxy_to_p48() -> None:
    account = SIPAccountConfig(sip_server="pbx.lab", outbound_proxy="sbc.lab", sip_user_id="1")
    assert GrandstreamProvisioner()._account_to_p_values(account)["P48"] == "sbc.lab"


def _file_p_values(sip: dict[str, Any]) -> dict[str, str]:
    template = SimpleNamespace(
        sip_settings=sip,
        codec_settings={},
        feature_settings={},
        provisioning_settings={},
        line_key_settings=[],
        raw_overrides={},
        network_settings={},
        display_settings={},
        security_settings={},
    )
    phone = SimpleNamespace(id=uuid4(), extension=None, sip_password_enc=None, settings={})
    service = ProvisioningService.__new__(ProvisioningService)
    xml = service._generate_grandstream_xml(phone, template)
    return dict(re.findall(r"<(P\d+)>([^<]*)</\1>", xml))


def test_the_provisioning_file_puts_the_port_in_p47_and_the_proxy_in_p48() -> None:
    p = _file_p_values({"server": "pbx.lab", "port": 5070, "outbound_proxy": "sbc.lab"})
    assert p["P47"] == "pbx.lab:5070" and p["P48"] == "sbc.lab"
    assert "P2327" not in p


def test_the_provisioning_file_with_the_default_port_leaves_p48_out() -> None:
    p = _file_p_values({"server": "pbx.lab", "port": 5060})
    assert p["P47"] == "pbx.lab" and "P48" not in p


# The push: the phone's answer to the P48 read decides whether the old port is cleared.


class _PhoneClient:
    def __init__(self, p48: str) -> None:
        self.p48 = p48
        self.written: dict[str, str] = {}

    async def __aenter__(self) -> _PhoneClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def get_config(self, keys: list[str]) -> dict[str, str]:
        assert keys == ["48"]
        return {"48": self.p48}

    async def set_config(self, values: dict[str, str]) -> bool:
        self.written = dict(values)
        return True


async def _push(
    monkeypatch: pytest.MonkeyPatch, p48: str, sip_port: int | None = 5060
) -> tuple[dict[str, Any], _PhoneClient]:
    from app.modules.voip import service as voip_service

    phone = SimpleNamespace(
        id=uuid4(), ip_address="10.250.20.31", extension_id=uuid4(), pbx_id=uuid4(), site_id=None
    )
    ext = SimpleNamespace(extension_number="7920", display_name="fsdn phone 7920")
    pbx = SimpleNamespace(
        id=phone.pbx_id,
        ip_address="10.250.0.16",
        sip_port=sip_port,
        pbx_type="freepbx",
        name="lab",
    )
    client = _PhoneClient(p48)

    class _Result:
        def __init__(self, row: Any) -> None:
            self.row = row

        def scalar_one_or_none(self) -> Any:
            return self.row

    class _DB:
        def __init__(self) -> None:
            self.rows = [ext, pbx]

        async def execute(self, *_a: Any, **_k: Any) -> _Result:
            return _Result(self.rows.pop(0))

        async def commit(self) -> None:
            return None

        async def refresh(self, *_a: Any) -> None:
            return None

    svc = voip_service.VoIPService.__new__(voip_service.VoIPService)
    svc.db = _DB()

    async def _phone(*_a: Any, **_k: Any) -> Any:
        return phone

    async def _client(*_a: Any) -> _PhoneClient:
        return client

    async def _secret(*_a: Any, **_k: Any) -> tuple[dict[str, str], dict[str, str]]:
        return {"7920": "sip-secret"}, {}

    async def _through_staging(*_a: Any, perform: Any, **_k: Any) -> dict[str, Any]:
        return await perform()

    async def _scope(*_a: Any) -> Any:
        return SimpleNamespace(organization_id=None, site_id=None)

    async def _audit(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr(voip_service, "_voip_live_writes_blocked", lambda: False)
    monkeypatch.setattr(svc, "get_phone_for_write", _phone, raising=False)
    monkeypatch.setattr(svc, "_grandstream_client_for_phone", _client, raising=False)
    monkeypatch.setattr(svc, "_with_adapter", _secret, raising=False)
    monkeypatch.setattr(svc, "_audit_device_mutation", _audit, raising=False)
    monkeypatch.setattr("app.services.device_writes.write_through_staging", _through_staging)
    monkeypatch.setattr("app.services.device_writes.device_scope", _scope)
    result = await svc.push_sip_config_to_phone(phone.id)
    return result, client


@pytest.mark.parametrize(
    ("sip_port", "server"),
    [(5160, "10.250.0.16:5160"), (5060, "10.250.0.16"), (None, "10.250.0.16")],
)
async def test_the_push_names_the_pbxs_sip_port(
    monkeypatch: pytest.MonkeyPatch, sip_port: int | None, server: str
) -> None:
    """E192: the push wrote the address alone, so a phone of a PBX on another SIP port
    was sent to 5060 and lost its registration."""
    result, client = await _push(monkeypatch, "", sip_port)
    assert client.written["P47"] == server and result["plan"]["P47"] == server


async def test_the_push_plan_has_no_p48(monkeypatch: pytest.MonkeyPatch) -> None:
    result, client = await _push(monkeypatch, "")
    assert "P48" not in result["plan"] and "P48" not in client.written
    assert client.written["P47"] == "10.250.0.16" and client.written["P34"] == "sip-secret"


async def test_the_push_clears_the_port_it_used_to_write(monkeypatch: pytest.MonkeyPatch) -> None:
    _, client = await _push(monkeypatch, "5060")
    assert client.written["P48"] == ""


async def test_the_push_leaves_a_real_outbound_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    _, client = await _push(monkeypatch, "sbc.lab")
    assert "P48" not in client.written
