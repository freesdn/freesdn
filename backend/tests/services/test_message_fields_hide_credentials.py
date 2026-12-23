# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A result's message shows an exception's text only through ``reply_text`` (N6d).

The VPN, SSO, VoIP and OpenWrt answers put an exception's text in their ``message``
(or a reason that ends up in one) as it came, and the API passes that message on as
it is. Such a text can quote a config line or a URL with a login: it is now hidden
whole when it may hold a credential, and kept when it does not.
"""

from __future__ import annotations

import os
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from app.adapters.base import AdapterResult
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.core.url_secrets import REPLY_TEXT_HIDDEN
from app.modules.voip.service import _sync_fetch
from app.schemas.vpn import _assert_openvpn_config_safe
from app.services import sso, vpn_integration
from app.services.sso import SSOService
from app.services.vpn_integration import NetbirdService, OpenVPNService, WireGuardService

LOGIN_URL = "https://root:hunter2@192.0.2.5/api"
_WG_CONF = "[Interface]\nPrivateKey = aGVsbG8=\nAddress = 10.10.0.2/32\n"


def _openvpn_service(tmp_path) -> OpenVPNService:
    service = OpenVPNService(config_dir=str(tmp_path / "etc-openvpn"))
    service.run_dir = str(tmp_path / "run")
    service.log_dir = str(tmp_path / "log")
    service.sidecar = True
    service.desired_dir = os.path.join(service.run_dir, "desired")
    for path in (os.path.join(service.config_dir, "client"), service.run_dir, service.log_dir):
        os.makedirs(path, exist_ok=True)
    return service


def _wireguard_service(tmp_path) -> WireGuardService:
    service = WireGuardService(config_dir=str(tmp_path / "wg"))
    service.run_dir = str(tmp_path / "run")
    service.desired_dir = os.path.join(service.run_dir, "desired")
    service.sidecar = True
    os.makedirs(service.config_dir, exist_ok=True)
    os.makedirs(service.run_dir, exist_ok=True)
    return service


@pytest.mark.parametrize("line", [f"<{LOGIN_URL}>", LOGIN_URL, f"remote {LOGIN_URL} udp"])
async def test_a_rejected_openvpn_config_line_with_a_login_is_not_quoted(tmp_path, line) -> None:
    """The validator quoted the line, so the whole reason was hidden. It names the line now."""
    answer = await _openvpn_service(tmp_path).connect("site1", config_content=f"client\n{line}\n")

    assert answer["success"] is False
    assert answer["message"].startswith("Rejected OpenVPN config: OpenVPN config line 2: ")
    assert "hunter2" not in answer["message"]


async def test_an_openvpn_config_error_quoting_a_login_is_hidden(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _openvpn_service(tmp_path)

    def refuse(_name: str, _content: str) -> str:
        raise ValueError(f"{LOGIN_URL} is not a host")

    monkeypatch.setattr(service, "_materialize_config", refuse)

    answer = await service.connect("site1", config_content="client\n")

    assert answer["message"] == f"Rejected OpenVPN config: {REPLY_TEXT_HIDDEN}"


async def test_a_rejected_openvpn_config_without_a_credential_keeps_its_reason(
    tmp_path,
) -> None:
    config = "client\nmanagement 127.0.0.1 7505\n"
    with pytest.raises(ValueError) as refused:
        _assert_openvpn_config_safe(config)

    answer = await _openvpn_service(tmp_path).connect("site1", config_content=config)

    assert answer["message"] == f"Rejected OpenVPN config: {refused.value}"
    assert REPLY_TEXT_HIDDEN not in answer["message"]


async def test_a_wireguard_config_error_quoting_a_login_is_hidden(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _wireguard_service(tmp_path)

    def refuse(_interface: str, _content: str) -> str:
        raise ValueError(f"Endpoint = {LOGIN_URL} is not a host")

    monkeypatch.setattr(service, "_materialize_config", refuse)

    answer = await service.connect("wgtest0", config_content=_WG_CONF)

    assert answer == {
        "success": False,
        "message": f"Rejected WireGuard config: {REPLY_TEXT_HIDDEN}",
    }


async def test_a_wireguard_write_error_without_a_credential_keeps_its_text(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _wireguard_service(tmp_path)

    def refuse(_interface: str, _content: str) -> str:
        raise OSError("No space left on device")

    monkeypatch.setattr(service, "_materialize_config", refuse)

    answer = await service.connect("wgtest0", config_content=_WG_CONF)

    assert answer["message"] == "Could not write WireGuard config: No space left on device"


def _saml_refusing(monkeypatch: pytest.MonkeyPatch, error: Exception) -> SimpleNamespace:
    url = "https://idp.example.com/saml/sso"

    async def request(method: str, asked: str, **_kw: object) -> httpx.Response:
        raise error

    monkeypatch.setattr(sso, "safe_http_request", request)
    return SimpleNamespace(
        oidc_issuer=None, oidc_discovery_url=None, saml_sso_url=url, saml_slo_url=None
    )


async def test_an_sso_url_check_quoting_a_login_is_hidden(monkeypatch) -> None:
    provider = _saml_refusing(monkeypatch, ValueError(f"{LOGIN_URL} resolves to a private host"))

    result = await SSOService.__new__(SSOService)._test_saml(provider)

    assert result.success is False
    assert result.message == f"SAML URL blocked (SSRF): {REPLY_TEXT_HIDDEN}"


async def test_an_sso_url_check_without_a_credential_keeps_its_reason(monkeypatch) -> None:
    provider = _saml_refusing(monkeypatch, ValueError("resolves to a private host"))

    result = await SSOService.__new__(SSOService)._test_saml(provider)

    assert result.message == "SAML URL blocked (SSRF): resolves to a private host"


async def _raises(error: Exception) -> Any:
    raise error


async def _answers(result: AdapterResult) -> AdapterResult:
    return result


async def test_a_pbx_sync_read_error_quoting_a_login_is_hidden() -> None:
    _data, raised = await _sync_fetch(_raises(RuntimeError(f"GET {LOGIN_URL} failed")), "Trunk")
    _data, failed = await _sync_fetch(_answers(AdapterResult.fail(f"refused: {LOGIN_URL}")), "IVR")

    assert raised == f"Trunk sync error: {REPLY_TEXT_HIDDEN}"
    assert failed == f"IVR: {REPLY_TEXT_HIDDEN}"


async def test_a_pbx_sync_read_error_without_a_credential_keeps_its_text() -> None:
    _data, raised = await _sync_fetch(_raises(RuntimeError("timed out")), "Trunk")
    _data, failed = await _sync_fetch(_answers(AdapterResult.fail("module not installed")), "IVR")

    assert raised == "Trunk sync error: timed out"
    assert failed == "IVR: module not installed"


def _openwrt_refusing(reason: str) -> OpenWRTAdapter:
    adapter = OpenWRTAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.uci_add.return_value = "cfg0a1b2c"
    api.reload_network.return_value = {"reload_skipped": True, "reason": reason}
    adapter._api = api  # type: ignore[assignment]
    return adapter


async def test_an_openwrt_reload_refusal_quoting_a_login_is_hidden_in_the_message() -> None:
    adapter = _openwrt_refusing(f"POST {LOGIN_URL}/ubus: connection reset")

    result = await adapter.create_static_route({"network": "10.9.0.0/24", "gateway": "10.0.0.1"})

    assert result.success
    assert "hunter2" not in (result.message or "")
    assert f"the network was not reloaded ({REPLY_TEXT_HIDDEN})" in (result.message or "")


# N6e: a command's raw output in a VPN reply (wg-quick, openvpn, the netbird CLI).


class _FakeProc:
    def __init__(self, returncode: int, stdout: bytes = b"", stderr: bytes = b"") -> None:
        self.returncode = returncode
        self._out = (stdout, stderr)

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._out

    def kill(self) -> None:
        pass


def _exec_answering(monkeypatch: pytest.MonkeyPatch, proc: _FakeProc) -> None:
    async def run(*_args: Any, **_kwargs: Any) -> _FakeProc:
        return proc

    monkeypatch.setattr(vpn_integration.asyncio, "create_subprocess_exec", run)


async def test_a_wireguard_down_error_quoting_a_login_is_hidden(tmp_path, monkeypatch) -> None:
    _exec_answering(monkeypatch, _FakeProc(1, stderr=f"wg-quick: bad line {LOGIN_URL}\n".encode()))

    answer = await _wireguard_service(tmp_path)._wg_quick("wg0", "down")

    assert answer == {"success": False, "message": REPLY_TEXT_HIDDEN}


async def test_a_wireguard_down_error_without_a_credential_keeps_its_text(
    tmp_path, monkeypatch
) -> None:
    _exec_answering(
        monkeypatch, _FakeProc(1, stderr=b"wg-quick: `wg0' is not a WireGuard interface\n")
    )

    answer = await _wireguard_service(tmp_path)._wg_quick("wg0", "down")

    assert answer["message"].startswith("wg-quick: `wg0' is not a WireGuard interface")


async def test_openvpn_refusing_a_config_line_with_a_login_is_hidden(tmp_path, monkeypatch) -> None:
    service = _openvpn_service(tmp_path)
    service.sidecar = False
    _exec_answering(
        monkeypatch,
        _FakeProc(1, stderr=f"Options error: Unrecognized option: {LOGIN_URL}".encode()),
    )

    answer = await service.connect("site1", config_content="client\nremote 192.0.2.5 1194\n")

    assert answer == {"success": False, "message": REPLY_TEXT_HIDDEN}


async def test_openvpn_refusing_a_config_without_a_credential_keeps_its_reason(
    tmp_path, monkeypatch
) -> None:
    service = _openvpn_service(tmp_path)
    service.sidecar = False
    _exec_answering(monkeypatch, _FakeProc(1, stderr=b"Options error: Unrecognized option: frob"))

    answer = await service.connect("site1", config_content="client\nremote 192.0.2.5 1194\n")

    assert answer == {"success": False, "message": "Options error: Unrecognized option: frob"}


async def test_netbird_up_quoting_a_login_is_hidden(monkeypatch) -> None:
    _exec_answering(
        monkeypatch, _FakeProc(1, stdout=f"Error: daemon up failed: dial {LOGIN_URL}".encode())
    )

    answer = await NetbirdService().connect()

    assert answer == {"success": False, "message": REPLY_TEXT_HIDDEN}


async def test_netbird_down_quoting_a_login_is_hidden_and_never_empty(monkeypatch) -> None:
    _exec_answering(monkeypatch, _FakeProc(1, stderr=f"failed: {LOGIN_URL}".encode()))
    assert await NetbirdService().disconnect() == {"success": False, "message": REPLY_TEXT_HIDDEN}

    _exec_answering(monkeypatch, _FakeProc(1))
    assert await NetbirdService().disconnect() == {
        "success": False,
        "message": "netbird down failed",
    }
