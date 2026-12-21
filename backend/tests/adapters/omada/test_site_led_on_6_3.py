"""Omada 6.3's site LED (lab 6.3.0.111, 2026-12-15).

It is the ``led`` section of the site settings, ``{"enable": ...}``: on or off for every
device of the site, with no schedule. A PATCH of ``setting`` with it is taken; an empty
section answers -1001 "Led parameter [enable] should not be null."; an unknown key is
answered "Success" and dropped. ``setting/ledSchedule``, where FreeSDN read and wrote,
answers -1600."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import (
    SETTING,
    UNSUPPORTED,
    FakeOlderController,
    FakeSettingsController,
    _install,
)

LED_SCHEDULE = f"/sites/{SITE}/setting/ledSchedule"


class FakeLedController(FakeSettingsController):
    """A 6.3 controller's site LED, as the lab answered."""

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == LED_SCHEDULE:
            return _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path == SETTING and isinstance(body, dict) and "led" in body:
            self.writes.append((method, path, body))
            if body["led"].get("enable") is None:
                return _err(-1001, "Led parameter [enable] should not be null.")
            if self.keeps:
                self.site_setting["led"] = {"enable": body["led"]["enable"]}
            return _ok(None)
        if path == LED_SCHEDULE:
            self.writes.append((method, path, body))
            return _err(*UNSUPPORTED)
        return super().write(method, path, body)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeLedController:
    ctrl = FakeLedController()
    _install(monkeypatch, ctrl)
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeOlderController:
    ctrl = FakeOlderController()
    del ctrl.site_setting["led"]
    ctrl.older[LED_SCHEDULE] = {"enabled": False}
    _install(monkeypatch, ctrl)
    return ctrl


async def test_the_led_is_read_from_the_site_settings(fake):
    client = (await _adapter())._client

    assert await client.get_led_schedule(SITE) == {"enable": True}


async def test_turning_the_leds_off_sends_the_led_section_only(fake):
    client = (await _adapter())._client

    await client.update_led_schedule(SITE, {"enable": False})

    assert fake.writes[-1] == ("PATCH", SETTING, {"led": {"enable": False}})
    assert fake.site_setting["led"] == {"enable": False}
    assert await client.get_led_schedule(SITE) == {"enable": False}


@pytest.mark.parametrize("config", [{"enabled": False, "timeRangeId": "t1"}, {}])
async def test_a_schedule_6_3_does_not_have_is_refused_before_anything_is_sent(fake, config):
    """6.3 answers "Success" to an unknown key and drops it."""
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="takes only enable"):
        await client.update_led_schedule(SITE, config)
    assert fake.writes == []


async def test_an_led_change_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: enable"):
        await client.update_led_schedule(SITE, {"enable": False})


@pytest.mark.parametrize("enable", [1, "off", None])
async def test_an_enable_that_is_not_true_or_false_is_refused_before_sending(fake, enable):
    """``1`` read back as ``true`` would pass a check by ``==``."""
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="true or false"):
        await client.update_led_schedule(SITE, {"enable": enable})
    assert fake.writes == []


async def test_an_odd_led_section_fails_the_read_and_keeps_the_6_3_path(fake):
    client = (await _adapter())._client
    fake.site_setting["led"] = {}

    with pytest.raises(OmadaApiError, match="could not be read"):
        await client.update_led_schedule(SITE, {"enable": False})
    fake.site_setting["led"] = {"enable": True}

    await client.update_led_schedule(SITE, {"enable": False})
    assert fake.writes[-1] == ("PATCH", SETTING, {"led": {"enable": False}})


async def test_an_empty_settings_answer_fails_and_keeps_the_6_3_path(fake):
    client = (await _adapter())._client
    kept = fake.site_setting
    fake.site_setting = {}

    with pytest.raises(OmadaApiError, match="could not be read"):
        await client.update_led_schedule(SITE, {"enable": False})
    fake.site_setting = kept

    await client.update_led_schedule(SITE, {"enable": False})
    assert fake.writes[-1] == ("PATCH", SETTING, {"led": {"enable": False}})


async def test_the_older_led_schedule_is_read_again_after_a_write(older):
    client = (await _adapter())._client
    assert await client.get_led_schedule(SITE) == {"enabled": False}

    await client.update_led_schedule(SITE, {"enabled": True})

    assert await client.get_led_schedule(SITE) == {"enabled": True}


async def test_a_firmware_without_the_section_uses_setting_led_schedule(older):
    client = (await _adapter())._client

    assert await client.get_led_schedule(SITE) == {"enabled": False}
    await client.update_led_schedule(SITE, {"enabled": True, "timeRangeId": "t1"})

    assert older.writes[-1] == ("PUT", LED_SCHEDULE, {"enabled": True, "timeRangeId": "t1"})


class FakeLedWriteUnserved(FakeLedController):
    """A controller that serves 6.3's site LED read, answers its write -1600, and
    answers "Success" at the older LED schedule whatever it is sent."""

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path == SETTING and isinstance(body, dict) and "led" in body:
            self.writes.append((method, path, body))
            return _err(*UNSUPPORTED)
        if path == LED_SCHEDULE:
            self.writes.append((method, path, body))
            return _ok(None)
        return super().write(method, path, body)


@pytest.fixture()
def write_unserved(monkeypatch: pytest.MonkeyPatch) -> FakeLedWriteUnserved:
    ctrl = FakeLedWriteUnserved()
    _install(monkeypatch, ctrl)
    return ctrl


async def test_6_3s_form_is_not_sent_to_the_older_schedule(write_unserved):
    """12-17 evening logic review (Medium): after 6.3's write answered -1600, its body
    went to the older schedule, which can answer "Success" for a key it drops."""
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="takes enabled, timeRangeId and ledOn"):
        await client.update_led_schedule(SITE, {"enable": False})

    assert [path for _, path, _ in write_unserved.writes] == [SETTING]


@pytest.mark.parametrize(
    ("config", "said"),
    [
        ({"enable": False, "timeRangeId": "t1"}, "it named enable"),
        ({"enabled": "false", "timeRangeId": "t1"}, "enabled is a bool"),
        ({"enabled": True, "timeRangeId": 7}, "timeRangeId is a str"),
        ({"enabled": True, "ledOn": 1}, "ledOn is a bool"),
    ],
)
async def test_a_body_not_in_the_older_form_is_not_sent_there(write_unserved, config, said):
    """12-18 review (Medium): after the remembered -1600, a mixed body passed the check
    that refused 6.3's keys only when they were all it named, and reached the older
    schedule, which can answer "Success" and drop what it does not know."""
    client = (await _adapter())._client
    with pytest.raises(OmadaApiError):
        await client.update_led_schedule(SITE, {"enable": False})
    sent = len(write_unserved.writes)

    with pytest.raises(OmadaApiError, match=said):
        await client.update_led_schedule(SITE, config)

    assert len(write_unserved.writes) == sent


async def test_the_older_body_reaches_the_older_schedule_once_6_3s_write_is_refused(
    write_unserved,
):
    """12-17 evening logic review (Medium): 6.3's check ran before the remembered
    -1600 and refused the older schedule's body."""
    client = (await _adapter())._client
    with pytest.raises(OmadaApiError):
        await client.update_led_schedule(SITE, {"enable": False})

    await client.update_led_schedule(SITE, {"enabled": True, "timeRangeId": "t1"})

    assert write_unserved.writes[-1] == (
        "PUT",
        LED_SCHEDULE,
        {"enabled": True, "timeRangeId": "t1"},
    )
