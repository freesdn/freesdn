"""Omada 6.3's 802.1X settings write (lab 6.3.0.111, 2026-12-15): ``setting/dot1x`` takes
the whole object by PATCH (one field alone: -1001 "Parameter [enable] should not be
null"); ``setting/lan/dot1x``, where FreeSDN wrote, and a PUT answer -1600. With 802.1X
off, a change is answered "Success." and nothing is kept."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.adapters.omada import client as client_mod
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok

DOT1X = f"/sites/{SITE}/setting/dot1x"
LAN_DOT1X = f"/sites/{SITE}/setting/lan/dot1x"
SETTINGS = {
    "authMode": 1,
    "authType": 1,
    "enable": False,
    "macFormat": 0,
    "resource": None,
    "vlanAssign": False,
}


class FakeDot1xController(FakeLanController):
    def __init__(self) -> None:
        super().__init__()
        self.dot1x: dict[str, Any] = dict(SETTINGS)
        self.dot1x_writes: list[tuple[str, str, Any]] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == DOT1X:
            return _ok(dict(self.dot1x))
        if path == LAN_DOT1X:
            return _err(-1600, "Unsupported request path.")
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path in (DOT1X, LAN_DOT1X):
            self.dot1x_writes.append((method, path, body))
            if path == LAN_DOT1X or method != "PATCH":
                return _err(-1600, "Unsupported request path.")
            missing = sorted(set(SETTINGS) - set(body))
            if missing:
                return _err(-1001, f"Parameter [{missing[0]}] should not be null.")
            if body["enable"]:
                self.dot1x = dict(body)
            elif self.dot1x["enable"]:
                self.dot1x = {k: body[k] for k in SETTINGS}  # switched off
            # Off and staying off: 6.3 answers success and keeps nothing.
            return _ok(None)
        return super().write(method, path, body)


@pytest.fixture(autouse=True)
def _forget_unsupported_endpoints():
    client_mod._UNSUPPORTED_ENDPOINTS.clear()
    yield
    client_mod._UNSUPPORTED_ENDPOINTS.clear()


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeDot1xController:
    ctrl = FakeDot1xController()

    def _build(*, base_url: str, verify: bool, timeout: Any, follow_redirects: bool, **_: Any):
        return httpx.AsyncClient(
            base_url=base_url,
            transport=httpx.MockTransport(ctrl.handler),
            follow_redirects=follow_redirects,
        )

    monkeypatch.setattr(client_mod, "build_async_client", _build)
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)
    return ctrl


async def test_one_setting_changes_and_the_rest_are_kept(fake):
    fake.dot1x["enable"] = True
    adapter = await _adapter()

    result = await adapter.update_dot1x_config({"vlanAssign": True})

    assert result.success, result.message
    assert fake.dot1x == {**SETTINGS, "enable": True, "vlanAssign": True}
    method, path, body = fake.dot1x_writes[-1]
    assert (method, path) == ("PATCH", DOT1X) and set(body) == set(SETTINGS)


async def test_the_change_goes_onto_todays_settings_not_a_cached_copy(fake):
    adapter = await _adapter()
    await adapter._client.get_dot1x_config(SITE)  # cached
    fake.dot1x["enable"] = True  # changed on the controller since

    result = await adapter.update_dot1x_config({"vlanAssign": True})

    assert result.success, result.message
    assert fake.dot1x["vlanAssign"] is True and fake.dot1x["enable"] is True


async def test_the_next_read_sees_the_write(fake):
    adapter = await _adapter()
    assert (await adapter._client.get_dot1x_config(SITE))["enable"] is False

    await adapter.update_dot1x_config({"enable": True, "radiusProfileId": "r1", "nasId": "n"})

    assert (await adapter._client.get_dot1x_config(SITE))["enable"] is True


async def test_a_change_the_controller_does_not_keep_is_a_failure(fake):
    adapter = await _adapter()  # 802.1X off: the controller keeps nothing

    result = await adapter.update_dot1x_config({"vlanAssign": True})

    assert not result.success
    assert "vlanAssign" in result.error and "only while 802.1X is on" in result.error
    assert fake.dot1x == SETTINGS


async def test_the_controllers_own_form_fields_are_sent(fake):
    adapter = await _adapter()
    change = {"enable": True, "radiusProfileId": "r1", "nasId": "fsdn", "guestVlan": -1}

    result = await adapter.update_dot1x_config(change)

    assert result.success, result.error
    assert {k: fake.dot1x[k] for k in change} == change


async def test_fields_the_controller_does_not_have_are_refused_before_sending(fake):
    adapter = await _adapter()

    result = await adapter.update_dot1x_config({"auth_mode": "port", "radius_host": "10.0.0.5"})

    assert not result.success
    assert "auth_mode" in result.error and "radius_host" in result.error
    assert result.message == result.error  # the route answers with the message
    assert fake.dot1x_writes == [] and fake.dot1x == SETTINGS


async def test_a_firmware_without_setting_dot1x_writes_the_older_path(fake):
    adapter = await _adapter()
    client_mod._UNSUPPORTED_ENDPOINTS.clear()
    fake_paths: list[str] = []

    async def _patch(method: str, path: str, **kwargs: Any) -> Any:
        fake_paths.append(path)
        if path.endswith("/setting/dot1x"):
            raise client_mod.OmadaUnsupportedEndpointError("-1600", adapter_id="omada")
        return {}

    adapter._client._request = _patch  # type: ignore[method-assign]

    await adapter._client.update_dot1x_config(SITE, dict(SETTINGS))

    assert fake_paths == [DOT1X, LAN_DOT1X]
