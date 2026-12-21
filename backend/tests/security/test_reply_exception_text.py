# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An exception's text reaches a reply only through ``reply_text`` (SORT N6).

About 280 replies put an exception's text in a detail or a field as it came: a
Proxmox connection error, a refused download or a database error could quote a URL
with a login. One test per shape a reply used: ``detail=str(e)``, an f-string
detail, and a field of a returned model. Each fails on the code before the fix
(the login reached the reply) and keeps a plain error readable.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.core.url_secrets import REPLY_TEXT_HIDDEN

_LOGIN_URL = "https://root:hunter2@10.0.0.5:8006/api2/json"


def _failing_hypervisor(error: Exception) -> type:
    class _Service:
        def __init__(self, _session: Any) -> None:
            pass

        async def get_dashboard(self, _ctrl: Any) -> Any:
            raise error

    return _Service


async def _dashboard_detail(monkeypatch: pytest.MonkeyPatch, error: Exception) -> Any:
    import app.modules.hypervisor.api as api

    async def _controller(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    monkeypatch.setattr(api, "_get_controller", _controller)
    monkeypatch.setattr(api, "HypervisorService", _failing_hypervisor(error))
    with pytest.raises(HTTPException) as raised:
        await api.get_dashboard(uuid4(), session=None, current_user=object())
    assert raised.value.status_code == 502
    return raised.value.detail


async def test_a_detail_of_str_e_hides_a_login(monkeypatch: pytest.MonkeyPatch) -> None:
    detail = await _dashboard_detail(
        monkeypatch, ConnectionError(f"Cannot connect to {_LOGIN_URL}")
    )

    assert "hunter2" not in str(detail)
    assert detail == REPLY_TEXT_HIDDEN


async def test_a_detail_of_str_e_keeps_a_plain_error(monkeypatch: pytest.MonkeyPatch) -> None:
    detail = await _dashboard_detail(monkeypatch, ConnectionError("Connection refused"))

    assert detail == "Connection refused"


async def test_an_f_string_detail_hides_a_login(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.api.v1.endpoints.plugins as plugins
    from app.api.v1.endpoints.marketplace import _download_and_verify

    async def _refused(_url: str) -> bytes:
        raise ValueError(f"Blocked download {_LOGIN_URL}/plugin.zip")

    monkeypatch.setattr(plugins, "_download_plugin_archive", _refused)
    plugin = SimpleNamespace(download_url="https://example.org/plugin.zip")

    with pytest.raises(HTTPException) as raised:
        await _download_and_verify(plugin)  # type: ignore[arg-type]

    assert raised.value.status_code == 400
    assert "hunter2" not in str(raised.value.detail)
    assert raised.value.detail == REPLY_TEXT_HIDDEN


async def test_a_returned_model_field_hides_a_login() -> None:
    from app.api.v1.endpoints.health import HealthStatus, check_database

    class _Session:
        async def execute(self, *_args: Any, **_kwargs: Any) -> Any:
            raise OSError("connection to postgresql://freesdn:hunter2@db:5432/freesdn failed")

    health = await check_database(_Session())  # type: ignore[arg-type]

    assert health.status == HealthStatus.UNHEALTHY
    assert "hunter2" not in (health.error or "")
    assert health.error == REPLY_TEXT_HIDDEN


# VoIP (SORT N6, second sweep): a phone's or a PBX's answer reaches the reply.

_PHONE_ANSWER = "Phone answered 401 for user=admin&password=hunter2"


def _voip_service(**methods: Any) -> Any:
    service = SimpleNamespace(organization_id=None, accessible_site_ids=None)
    for name, error in methods.items():

        async def _raise(*_args: Any, _error: Exception = error, **_kwargs: Any) -> Any:
            raise _error

        setattr(service, name, _raise)
    return service


async def test_a_voip_push_reply_hides_a_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.modules.voip.api as voip_api
    from app.modules.voip.service import VoIPError

    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)
    data = SimpleNamespace(sip_password=None, account_index=1, dry_run=False, extension_id=None)
    service = _voip_service(push_sip_config_to_phone=VoIPError(_PHONE_ANSWER))

    with pytest.raises(HTTPException) as raised:
        await voip_api.push_sip_config_to_phone(uuid4(), data, object(), service)

    assert raised.value.status_code == 400
    assert "hunter2" not in str(raised.value.detail)
    assert raised.value.detail == REPLY_TEXT_HIDDEN


async def test_a_voip_push_reply_keeps_the_sip_secret_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.modules.voip.api as voip_api
    from app.modules.voip.service import VoIPError

    hint = "Give the SIP secret; FreeSDN reads an extension's secret only from FreePBX"
    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)
    data = SimpleNamespace(sip_password=None, account_index=1, dry_run=False, extension_id=None)
    service = _voip_service(push_sip_config_to_phone=VoIPError(hint))

    with pytest.raises(HTTPException) as raised:
        await voip_api.push_sip_config_to_phone(uuid4(), data, object(), service)

    assert raised.value.detail == hint


async def test_a_pbx_refusal_reply_hides_a_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.modules.voip.api as voip_api
    import app.modules.voip.events as voip_events
    from app.modules.voip.service import PBXRefusedError

    async def _no_event(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)
    monkeypatch.setattr(voip_events, "record_pbx_action", _no_event)
    data = SimpleNamespace(extension="101", destination="102", caller_id=None, context=None)
    service = _voip_service(originate_call=PBXRefusedError(f"Originate via {_LOGIN_URL} failed"))

    with pytest.raises(HTTPException) as raised:
        # The route's event row (in its finally) names the caller's organization.
        user = SimpleNamespace(id=uuid4(), organization_id=uuid4())
        await voip_api.originate_call(uuid4(), data, user, service)

    assert raised.value.status_code == 409
    assert "hunter2" not in str(raised.value.detail)
    assert raised.value.detail == REPLY_TEXT_HIDDEN


async def test_a_pbx_update_reply_hides_a_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.modules.voip.api as voip_api
    from app.modules.voip.service import VoIPError

    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)
    data = SimpleNamespace(model_dump=lambda **_kwargs: {})
    service = _voip_service(update_pbx=VoIPError(f"Cannot reach {_LOGIN_URL}"))

    with pytest.raises(HTTPException) as raised:
        await voip_api.update_pbx(uuid4(), data, object(), service)

    assert raised.value.status_code == 400
    assert "hunter2" not in str(raised.value.detail)
    assert raised.value.detail == REPLY_TEXT_HIDDEN


# An adapter result's error (SORT N6, second sweep): services raise with result.error.


async def test_an_openwrt_result_error_hides_a_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.services.adapter_openwrt import GatewayOpenWrtService

    service = GatewayOpenWrtService.__new__(GatewayOpenWrtService)

    async def _controller(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    class _Client:
        async def get_device_info(self) -> Any:
            return SimpleNamespace(success=False, error=f"ubus call to {_LOGIN_URL} failed")

    async def _adapter(_ctrl: Any) -> Any:
        return _Client()

    monkeypatch.setattr(service, "_resolve_controller_or_gateway", _controller, raising=False)
    monkeypatch.setattr(service, "_get_adapter", _adapter, raising=False)

    with pytest.raises(HTTPException) as raised:
        await service.get_device_info(uuid4(), uuid4())

    assert raised.value.status_code == 502
    assert "hunter2" not in str(raised.value.detail)
    assert raised.value.detail == REPLY_TEXT_HIDDEN


@pytest.mark.parametrize(
    "text",
    [
        "OpenWRT login failed \u2014 invalid credentials",
        "OpenWRT authentication failed",
        "OpenWRT permission denied: network.interface.dump",
    ],
)
def test_the_openwrt_texts_the_ui_hint_reads_are_kept(text: str) -> None:
    # The OpenWrt tab shows a "no credentials saved" hint when the device-info error
    # holds auth or login; these texts must reach it as they are.
    from app.core.url_secrets import reply_text

    assert reply_text(text) == text
