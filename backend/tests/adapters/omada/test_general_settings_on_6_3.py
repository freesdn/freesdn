"""Omada 6.3's controller general settings (lab 6.3.0.111, 2026-12-15).

They are the ``general`` section of the controller settings (``controller/setting``):
name, time zone, region, daylight saving and NTP, taken only whole by PATCH (a partial
one answers -1 "General error"). The lab, a software controller (``hardware: false``),
keeps a name change and answers "Success" to an NTP change it does not keep.
``setting/global``, where FreeSDN wrote, answers -1600."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    CONTROLLER,
    FakeMailController,
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

OLD_GLOBAL = "/setting/global"
GENERAL = {
    "name": "lab",
    "timeZone": "UTC",
    "region": "Germany",
    "dst": {"enable": False, "mode": 0, "start": {"month": 3}, "end": {"month": 10}},
    "ntpEnable": False,
    "ntpServers": [],
}
NTP = ("ntpEnable", "ntpServers")


class FakeGeneralController(FakeMailController):
    """A 6.3 controller's general section, as the lab answered."""

    controller_paths = (CONTROLLER, OLD_GLOBAL)

    def __init__(self, *, older: bool = False, hardware: bool = False) -> None:
        super().__init__(older=older)
        self.hardware = hardware
        self.general: dict[str, Any] = copy.deepcopy(GENERAL)
        self.older_global: dict[str, Any] = {"language": "en"}

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == CONTROLLER and not self.older:
            return _ok({"hardware": self.hardware, "general": copy.deepcopy(self.general)})
        if path == OLD_GLOBAL:
            return _ok(dict(self.older_global)) if self.older else _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path == CONTROLLER and not self.older and "general" in body:
            self.writes.append((method, path, copy.deepcopy(body)))
            section = body["general"]
            if method != "PATCH":
                return _err(*UNSUPPORTED)
            if set(GENERAL) - set(section):
                return _err(-1, "General error.")
            kept = {k: v for k, v in section.items() if k in GENERAL}
            if not self.hardware:  # a software controller drops NTP, says Success
                kept.update({k: self.general[k] for k in NTP})
            self.general = kept
            return _ok(None)
        if path == OLD_GLOBAL:
            self.writes.append((method, path, body))
            if not self.older:
                return _err(*UNSUPPORTED)
            self.older_global = dict(body)
            return _ok(None)
        return super().write(method, path, body)


def _fake(monkeypatch: pytest.MonkeyPatch, **kwargs: Any) -> FakeGeneralController:
    ctrl = FakeGeneralController(**kwargs)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_a_name_change_sends_the_whole_general_section(monkeypatch):
    fake = _fake(monkeypatch)
    client = (await _adapter())._client

    await client.update_controller_global_settings({"name": "lab-2"})

    method, path, body = fake.writes[-1]
    assert (method, path) == ("PATCH", CONTROLLER)
    assert body == {"general": {**GENERAL, "name": "lab-2"}}
    assert (await client.get_controller_global_settings())["name"] == "lab-2"


async def test_an_ntp_change_a_software_controller_drops_is_a_failure(monkeypatch):
    _fake(monkeypatch)
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="did not keep: ntpEnable, ntpServers"):
        await client.update_controller_global_settings(
            {"ntpEnable": True, "ntpServers": ["pool.ntp.org"]}
        )


async def test_an_ntp_server_name_is_sent_as_an_address(monkeypatch):
    fake = _fake(monkeypatch, hardware=True)
    client = (await _adapter())._client

    await client.update_controller_global_settings(
        {"ntpEnable": True, "ntpServers": ["pool.ntp.org"]}
    )

    sent = fake.writes[-1][2]["general"]
    assert sent["ntpServers"] == [{"address": "pool.ntp.org"}]
    assert fake.general["ntpEnable"] is True


async def test_a_daylight_saving_change_keeps_the_rest_of_its_section(monkeypatch):
    fake = _fake(monkeypatch)
    client = (await _adapter())._client

    await client.update_controller_global_settings({"dst": {"enable": True}})

    assert fake.general["dst"] == {**GENERAL["dst"], "enable": True}


async def test_a_key_the_section_does_not_have_is_refused_before_anything_is_sent(
    monkeypatch,
):
    fake = _fake(monkeypatch)
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="may set only .* it named language"):
        await client.update_controller_global_settings({"language": "de"})
    assert fake.writes == []


async def test_a_firmware_without_the_section_writes_setting_global(monkeypatch):
    fake = _fake(monkeypatch, older=True)
    client = (await _adapter())._client

    await client.update_controller_global_settings({"language": "de"})

    assert fake.writes[-1] == ("PUT", OLD_GLOBAL, {"language": "de"})
    assert fake.older_global == {"language": "de"}
