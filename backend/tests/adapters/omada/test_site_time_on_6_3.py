"""Omada 6.3's site time settings (lab 6.3.0.111, 2026-12-15).

The time zone, NTP and daylight saving live in the ``site`` section of the site settings
with the site's name, key, region and scenario. 6.3 takes the section only whole, by
PATCH of ``setting``: a partial section answers -1001 "Parameter [region] is null |
Parameter [scenario] is null | Parameter [timeZone] is null". ``setting/time``, where
FreeSDN wrote, answers -1600."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada import client as client_mod
from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import (
    SETTING,
    UNSUPPORTED,
    FakeOlderController,
    FakeSettingsController,
    _install,
)

TIME = f"/sites/{SITE}/setting/time"
SITE_SECTION = {
    "name": "Default",
    "key": "Default",
    "region": "Germany",
    "scenario": "Office",
    "timeZone": "UTC",
    "ntpEnable": False,
    "ntpServers": [],
    "dst": {"enable": False, "status": False},
}
REQUIRED = ("region", "scenario", "timeZone")


class FakeTimeController(FakeSettingsController):
    """A 6.3 controller's site section, as the lab answered."""

    def __init__(self) -> None:
        super().__init__()
        self.site_setting["site"] = copy.deepcopy(SITE_SECTION)

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == TIME:
            return _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path == SETTING and isinstance(body, dict) and "site" in body:
            self.writes.append((method, path, body))
            if method != "PATCH":
                return _err(*UNSUPPORTED)
            missing = [key for key in REQUIRED if body["site"].get(key) is None]
            if missing:
                return _err(-1001, "".join(f"Parameter [{key}] is null\n" for key in missing))
            if self.keeps:
                kept = copy.deepcopy(body["site"])
                # A bare server name is stored as the object the read gives back.
                kept["ntpServers"] = [
                    {"address": s} if isinstance(s, str) else s for s in kept["ntpServers"]
                ]
                self.site_setting["site"] = kept
            return _ok(None)
        if path == TIME:
            self.writes.append((method, path, body))
            return _err(*UNSUPPORTED)
        return super().write(method, path, body)


@pytest.fixture(autouse=True)
def _forget_unsupported_endpoints():
    client_mod._UNSUPPORTED_ENDPOINTS.clear()
    yield
    client_mod._UNSUPPORTED_ENDPOINTS.clear()


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeTimeController:
    ctrl = FakeTimeController()
    _install(monkeypatch, ctrl)
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeOlderController:
    ctrl = FakeOlderController()
    ctrl.older[TIME] = {"timezone": "UTC", "mode": "auto"}
    _install(monkeypatch, ctrl)
    return ctrl


async def test_a_time_change_sends_the_whole_site_section_and_nothing_else(fake):
    client = (await _adapter())._client

    await client.update_site_time_config(SITE, {"ntpEnable": True, "ntpServers": ["pool.ntp.org"]})

    method, path, body = fake.writes[-1]
    assert (method, path) == ("PATCH", SETTING)
    servers = [{"address": "pool.ntp.org"}]
    assert body == {"site": {**SITE_SECTION, "ntpEnable": True, "ntpServers": servers}}
    assert fake.site_setting["site"]["ntpEnable"] is True


async def test_a_server_in_the_form_the_read_gives_is_sent_as_it_is(fake):
    client = (await _adapter())._client
    servers = [{"address": "192.0.2.123"}]

    await client.update_site_time_config(SITE, {"ntpEnable": True, "ntpServers": servers})

    assert fake.writes[-1][2]["site"]["ntpServers"] == servers


async def test_a_daylight_saving_change_keeps_the_rest_of_its_section(fake):
    client = (await _adapter())._client

    await client.update_site_time_config(SITE, {"dst": {"enable": True}})

    assert fake.writes[-1][2]["site"]["dst"] == {"enable": True, "status": False}


async def test_a_time_change_may_not_rename_the_site(fake):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="may set only .* it named name, region"):
        await client.update_site_time_config(SITE, {"name": "x", "region": "y"})
    assert fake.writes == []


async def test_a_time_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: ntpEnable"):
        await client.update_site_time_config(SITE, {"ntpEnable": True})


async def test_the_next_read_sees_the_change(fake):
    client = (await _adapter())._client
    assert (await client.get_site_time_config(SITE))["timeZone"] == "UTC"

    await client.update_site_time_config(SITE, {"timeZone": "Europe/Berlin"})

    assert (await client.get_site_time_config(SITE))["timeZone"] == "Europe/Berlin"


async def test_a_firmware_without_the_site_section_writes_setting_time(older):
    client = (await _adapter())._client

    await client.update_site_time_config(SITE, {"timezone": "UTC", "mode": "manual"})

    assert older.writes[-1] == ("PUT", TIME, {"timezone": "UTC", "mode": "manual"})
    assert older.older[TIME] == {"timezone": "UTC", "mode": "manual"}
