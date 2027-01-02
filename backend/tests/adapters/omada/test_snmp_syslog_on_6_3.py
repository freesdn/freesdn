"""Omada 6.3's SNMP and remote logging (syslog) settings (lab 6.3.0.111, 2026-12-15).

SNMP lives at ``setting/snmp`` and is taken only whole, by PUT (a PATCH answers -1600, a
PUT of one field -1001 "must not be null"). Remote logging is the ``remoteLog`` section of
the site settings, taken only whole by PATCH of ``setting`` (one field alone: -1001
"Remote log parameter [enable] should not be null."). ``setting/monitoring/snmp`` and
``setting/monitoring/syslog``, where FreeSDN read and wrote, answer -1600."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada import client as client_mod
from app.adapters.omada.exceptions import OmadaApiError, OmadaUnsupportedEndpointError
from app.services.adapter_omada_system import _scrub
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok

SNMP = f"/sites/{SITE}/setting/snmp"
SETTING = f"/sites/{SITE}/setting"
OLD_SNMP = f"/sites/{SITE}/setting/monitoring/snmp"
OLD_SYSLOG = f"/sites/{SITE}/setting/monitoring/syslog"
SNMP_SETTINGS = {
    "authMode": 1,
    "contact": "",
    "location": "",
    "osgSupportSnmp": True,
    "privacyMode": 1,
    "resource": 0,
    "securityLevel": 1,
    "snmpV1V2CEnable": False,
    "snmpV3Enable": False,
}
REMOTE_LOG = {"enable": False, "moreClientLog": False, "port": 514}
UNSUPPORTED = (-1600, "Unsupported request path.")


class FakeSettingsController(FakeLanController):
    """A 6.3 controller's SNMP and site settings, as the lab answered."""

    def __init__(self) -> None:
        super().__init__()
        self.snmp: dict[str, Any] = dict(SNMP_SETTINGS)
        self.site_setting: dict[str, Any] = {
            "led": {"enable": True},
            "remoteLog": dict(REMOTE_LOG),
            "deviceAccount": {"username": "admin", "password": "device-secret"},
        }
        self.keeps = True
        self.writes: list[tuple[str, str, Any]] = []
        self.reads: list[str] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        self.reads.append(path)
        if path == SNMP:
            return _ok(dict(self.snmp))
        if path == SETTING:
            return _ok(copy.deepcopy(self.site_setting))
        if path in (OLD_SNMP, OLD_SYSLOG):
            return _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path == SNMP:
            self.writes.append((method, path, body))
            if method != "PUT":
                return _err(*UNSUPPORTED)
            if set(SNMP_SETTINGS) - set(body):
                return _err(-1001, "must not be null\nmust not be null\n")
            if self.keeps:
                # Kept, but not read back: the GET leaves the community out.
                self.snmp = {k: v for k, v in body.items() if k != "communityString"}
            return _ok(None)
        if path == SETTING:
            self.writes.append((method, path, body))
            if method != "PATCH":
                return _err(*UNSUPPORTED)
            section = body.get("remoteLog")
            if section is not None:
                missing = sorted(set(REMOTE_LOG) - set(section))
                if missing:
                    return _err(-1001, f"Remote log parameter [{missing[0]}] should not be null.")
                if self.keeps:
                    self.site_setting["remoteLog"] = dict(section)
            return _ok(None)
        if path in (OLD_SNMP, OLD_SYSLOG):
            self.writes.append((method, path, body))
            return _err(*UNSUPPORTED)
        return super().write(method, path, body)


class Fake62SnmpController(FakeSettingsController):
    """6.2.14.11's SNMP (lab 1059, 2026-12-21): no contact or location; a PUT naming them
    is answered success and they are dropped."""

    def __init__(self) -> None:
        super().__init__()
        self.snmp = {k: v for k, v in SNMP_SETTINGS.items() if k not in ("contact", "location")}

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path == SNMP and method == "PUT":
            self.writes.append((method, path, body))
            dropped = ("contact", "location", "communityString")
            self.snmp = {k: v for k, v in body.items() if k not in dropped}
            return _ok(None)
        return super().write(method, path, body)


class FakeOlderController(FakeSettingsController):
    """A firmware without the 6.3 homes: the older paths answer."""

    def __init__(self) -> None:
        super().__init__()
        del self.site_setting["remoteLog"]
        self.older: dict[str, dict[str, Any]] = {
            OLD_SNMP: {"enabled": False},
            OLD_SYSLOG: {"enabled": False},
        }
        self.refuses_older_writes = False

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == SNMP:
            return _err(*UNSUPPORTED)
        if path in self.older:
            return _ok(dict(self.older[path]))
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path in self.older:
            self.writes.append((method, path, body))
            if self.refuses_older_writes:
                return _err(*UNSUPPORTED)
            self.older[path] = dict(body)
            return _ok(None)
        if path == SNMP:
            self.writes.append((method, path, body))
            return _err(*UNSUPPORTED)
        return super().write(method, path, body)


@pytest.fixture(autouse=True)
def _forget_unsupported_endpoints():
    client_mod._UNSUPPORTED_ENDPOINTS.clear()
    yield
    client_mod._UNSUPPORTED_ENDPOINTS.clear()


def _install(monkeypatch: pytest.MonkeyPatch, ctrl: FakeSettingsController) -> None:
    def _build(*, base_url: str, verify: bool, timeout: Any, follow_redirects: bool, **_: Any):
        return httpx.AsyncClient(
            base_url=base_url,
            transport=httpx.MockTransport(ctrl.handler),
            follow_redirects=follow_redirects,
        )

    monkeypatch.setattr(client_mod, "build_async_client", _build)
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeSettingsController:
    ctrl = FakeSettingsController()
    _install(monkeypatch, ctrl)
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeOlderController:
    ctrl = FakeOlderController()
    _install(monkeypatch, ctrl)
    return ctrl


async def test_snmp_is_read_where_6_3_keeps_it(fake):
    client = (await _adapter())._client

    assert await client.get_snmp_config(SITE) == SNMP_SETTINGS
    assert OLD_SNMP not in fake.reads


async def test_one_snmp_setting_is_sent_whole_and_kept(fake):
    client = (await _adapter())._client

    await client.update_snmp_config(SITE, {"contact": "noc@example.test"})

    assert fake.snmp == {**SNMP_SETTINGS, "contact": "noc@example.test"}
    method, path, body = fake.writes[-1]
    assert (method, path) == ("PUT", SNMP) and set(body) == set(SNMP_SETTINGS)


async def test_the_snmp_change_goes_onto_todays_settings_not_a_cached_copy(fake):
    client = (await _adapter())._client
    await client.get_snmp_config(SITE)  # cached
    fake.snmp["location"] = "rack 2"  # changed on the controller since

    await client.update_snmp_config(SITE, {"contact": "noc"})

    assert fake.snmp["location"] == "rack 2" and fake.snmp["contact"] == "noc"


async def test_an_snmp_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: contact"):
        await client.update_snmp_config(SITE, {"contact": "noc"})


async def test_a_contact_for_6_2_is_refused_unsent_and_the_rest_is_taken(monkeypatch):
    """6.2 would make the rest of the change and drop the contact and location."""
    ctrl = Fake62SnmpController()
    _install(monkeypatch, ctrl)
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="no contact or location .*Nothing was sent"):
        await client.update_snmp_config(SITE, {"contact": "noc", "location": "r2", "authMode": 2})
    assert ctrl.writes == [] and ctrl.snmp["authMode"] == 1

    await client.update_snmp_config(SITE, {"authMode": 2})
    assert ctrl.snmp["authMode"] == 2 and "contact" not in ctrl.writes[-1][2]


async def test_a_community_is_sent_but_not_compared_after(fake):
    """The controller may not read a community back; its absence is not a failure."""
    client = (await _adapter())._client

    await client.update_snmp_config(SITE, {"snmpV1V2CEnable": True, "communityString": "c1"})

    method, path, body = fake.writes[-1]
    assert body["communityString"] == "c1" and body["snmpV1V2CEnable"] is True


async def test_a_refused_community_names_the_rule(fake, monkeypatch):
    """E1817: the lab answered -30105 "Invalid password." to a short one, and the change said
    "error -30105", with which nobody knew what to enter."""
    client = (await _adapter())._client
    real = fake.write

    def _refuse(method: str, path: str, body: Any) -> httpx.Response:
        return _err(-30105, "Invalid password.") if path == SNMP else real(method, path, body)

    monkeypatch.setattr(fake, "write", _refuse)
    with pytest.raises(OmadaApiError) as refused:
        await client.update_snmp_config(SITE, {"snmpV1V2CEnable": True, "communityString": "c1"})
    words = refused.value.refusal_words
    assert "at least 10 characters" in words and words.endswith("error -30105")
    assert "c1" not in words


async def test_remote_logging_is_read_from_the_site_settings(fake):
    client = (await _adapter())._client

    assert await client.get_syslog_config(SITE) == REMOTE_LOG
    assert OLD_SYSLOG not in fake.reads


async def test_one_remote_logging_setting_sends_the_whole_section_and_nothing_else(fake):
    client = (await _adapter())._client

    await client.update_syslog_config(SITE, {"port": 515})

    assert fake.site_setting["remoteLog"] == {**REMOTE_LOG, "port": 515}
    method, path, body = fake.writes[-1]
    assert (method, path) == ("PATCH", SETTING)
    # Only the section: the device account (with its password) is never sent back.
    assert body == {"remoteLog": {**REMOTE_LOG, "port": 515}}


async def test_a_remote_logging_value_not_kept_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: port"):
        await client.update_syslog_config(SITE, {"port": 515})


async def test_a_firmware_without_the_6_3_homes_uses_the_older_paths(older):
    client = (await _adapter())._client

    assert await client.get_snmp_config(SITE) == {"enabled": False}
    assert await client.get_syslog_config(SITE) == {"enabled": False}
    await client.update_snmp_config(SITE, {"enabled": True})
    await client.update_syslog_config(SITE, {"enabled": True})

    assert older.older == {OLD_SNMP: {"enabled": True}, OLD_SYSLOG: {"enabled": True}}


async def test_a_firmware_serving_neither_says_so(fake):
    client = (await _adapter())._client
    del fake.site_setting["remoteLog"]

    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.update_syslog_config(SITE, {"port": 515})
    assert not any(path == SETTING for _, path, _ in fake.writes)


async def test_a_settings_write_is_seen_by_the_next_ordinary_read(fake):
    """The writes read back fresh, but the page's next read came from the cache: the old
    value for up to a minute after a change the controller kept."""
    client = (await _adapter())._client
    assert (await client.get_snmp_config(SITE))["contact"] == ""
    assert (await client.get_syslog_config(SITE))["port"] == 514

    await client.update_snmp_config(SITE, {"contact": "noc"})
    await client.update_syslog_config(SITE, {"port": 515})

    assert (await client.get_snmp_config(SITE))["contact"] == "noc"
    assert (await client.get_syslog_config(SITE))["port"] == 515


async def test_an_older_path_that_refuses_a_write_keeps_its_reads(older):
    """A refused write is remembered apart from the reads of the same path."""
    client = (await _adapter())._client
    older.refuses_older_writes = True

    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.update_snmp_config(SITE, {"enabled": True})
    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.update_syslog_config(SITE, {"enabled": True})

    assert await client.get_snmp_config(SITE) == {"enabled": False}
    assert await client.get_syslog_config(SITE) == {"enabled": False}
    sent = len(older.writes)
    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.update_snmp_config(SITE, {"enabled": True})
    assert len(older.writes) == sent


def test_6_3_snmp_secrets_are_hidden_from_the_page():
    shown = _scrub({"communityString": "c1", "privacyPassword": "p1", "contact": "noc"})

    assert shown == {
        "communityString": "***redacted***",
        "privacyPassword": "***redacted***",
        "contact": "noc",
    }
