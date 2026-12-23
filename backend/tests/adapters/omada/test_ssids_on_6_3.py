"""Omada 6.3's SSIDs (lab 6.3.0.111, 2026-12-15, an open test SSID and a lab key, no
access points).

A create without the fields 6.3 needs is refused (-1001 "rateLimit should not be null",
"pmfMode should be 1 or 2 or 3"); a key alone is refused; the SSID comes back as
``ssidId``. A partial PATCH is refused; the whole SSID is taken. ``vlanId`` alone is
answered "Success" with the VLAN left off (6.3 keeps ``vlanSetting``); ``ssidEnable`` is
not a site-wide setting there (the PATCH keeps nothing)."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install

GROUP = "wg-fake-1"
WLANS = f"/sites/{SITE}/setting/wlans"
SSIDS = f"{WLANS}/{GROUP}/ssids"
NEEDED = ("rateLimit", "wlanScheduleEnable", "macFilterEnable")


class FakeSsidController(FakeLanController):
    """A 6.3 controller's WLAN group and SSIDs, as the lab answered."""

    def __init__(self) -> None:
        super().__init__()
        self.ssids: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.drops_vlan = False

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == WLANS:  # in one piece: no row count and no page number (recorded)
            groups = [{"id": GROUP, "name": "Default", "primary": True}]
            return _ok({"data": groups, "maxSsids2G": 16, "maxSsids5G": 16})
        if path == SSIDS:
            return _ok(_page([copy.deepcopy(s) for s in self.ssids.values()], params))
        return super().route(path, params)

    def _keep(self, row: dict[str, Any], body: dict[str, Any]) -> None:
        for key, value in body.items():
            if key in ("enable", "vlanId", "ssidEnable", "id"):
                continue  # 6.3 drops these silently
            row[key] = copy.deepcopy(value)
        setting = row.get("vlanSetting") or {}
        if self.drops_vlan:
            row["vlanEnable"], row["vlanSetting"] = False, {"mode": 0, "customConfig": {}}
        elif setting.get("mode") == 1:
            # The text is what is in force; it follows the number only when it is not sent.
            custom = setting["customConfig"]
            custom.setdefault("vlanPoolIds", str(custom.get("vlanId")))
            setting["currentVlanIds"] = custom["vlanPoolIds"]

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if not path.startswith(SSIDS):
            return super().write(method, path, body)
        self.sent.append((method, path, copy.deepcopy(body)))
        if method == "DELETE":
            self.ssids.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        missing = [k for k in NEEDED if body.get(k) is None]
        if missing:
            return _err(-1001, f"{missing[0]} should not be null\n")
        if (body.get("pskSetting") or {}).get("versionPsk") == 4 and body.get("pmfMode") == 3:
            return _err(-33254, "Invalid SSID pmf mode config.")
        if method == "POST":
            if body.get("pmfMode") not in (1, 2, 3):
                return _err(-1001, "Parameter [pmfMode] should be 1 or 2 or 3\n")
            psk = body.get("pskSetting")
            if psk is not None and "versionPsk" not in psk:
                return _err(-1001, "Invalid request parameters.")
            sid = f"ssid-fake-{len(self.ssids) + 1}"
            row: dict[str, Any] = {"id": sid, "ssidEnable": True, "vlanEnable": False}
            self._keep(row, body)
            self.ssids[sid] = row
            return _ok({"ssidId": sid})
        row = self.ssids[path.rsplit("/", 1)[1]]
        self._keep(row, body)
        return _ok(None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeSsidController:
    ctrl = FakeSsidController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _freesdn_create(**extra: Any) -> dict[str, Any]:
    """What network.py sends for a new SSID."""
    return {"name": "lab-wifi", "security": 0, "band": 3, "broadcast": True, **extra}


async def test_a_create_sends_the_fields_6_3_needs(fake):
    client = (await _adapter())._client

    made = await client.create_ssid(SITE, _freesdn_create())

    body = fake.sent[-1][2]
    assert body["pmfMode"] == 3
    assert body["rateLimit"] == {"downLimitEnable": False, "upLimitEnable": False}
    assert body["wlanScheduleEnable"] is False and body["macFilterEnable"] is False
    assert (body["name"], body["security"], body["band"]) == ("lab-wifi", 0, 3)
    assert made["id"] == "ssid-fake-1"


async def test_a_create_sends_the_rate_control_6_2_needs(fake):
    """6.2.14.11 answers a create without it -1 "General error." (lab 1059)."""
    client = (await _adapter())._client

    await client.create_ssid(SITE, _freesdn_create())

    rate = fake.sent[-1][2]["rateAndBeaconCtrl"]
    assert rate == {"rate2gCtrlEnable": False, "rate5gCtrlEnable": False}


async def test_a_key_goes_with_wpa2_aes(fake):
    client = (await _adapter())._client

    await client.create_ssid(
        SITE, _freesdn_create(security=3, pskSetting={"securityKey": "test-key-1"})
    )

    psk = fake.sent[-1][2]["pskSetting"]
    assert psk["securityKey"] == "test-key-1"
    assert (psk["versionPsk"], psk["encryptionPsk"]) == (2, 3)


async def test_a_vlan_goes_in_vlan_setting(fake):
    client = (await _adapter())._client

    await client.create_ssid(SITE, _freesdn_create(vlanEnable=True, vlanId=100))

    body = fake.sent[-1][2]
    assert body["vlanEnable"] is True
    assert body["vlanSetting"] == {"mode": 1, "customConfig": {"vlanId": 100}}
    assert "vlanId" not in body
    assert fake.ssids["ssid-fake-1"]["vlanSetting"]["customConfig"]["vlanId"] == 100


async def test_a_vlan_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.drops_vlan = True

    with pytest.raises(OmadaApiError, match="did not keep: vlanEnable, vlanSetting"):
        await client.create_ssid(SITE, _freesdn_create(vlanEnable=True, vlanId=100))


async def test_an_update_sends_the_whole_ssid(fake):
    client = (await _adapter())._client
    await client.create_ssid(SITE, _freesdn_create())

    await client.update_ssid(
        SITE,
        "ssid-fake-1",
        {
            "name": "lab-wifi-2",
            "broadcast": False,
            "security": 0,
            "band": 3,
            "vlanEnable": False,
            "enable": True,
        },
        wlan_id=GROUP,
    )

    method, path, body = fake.sent[-1]
    assert (method, path) == ("PATCH", f"{SSIDS}/ssid-fake-1")
    assert body["rateLimit"] == {"downLimitEnable": False, "upLimitEnable": False}
    assert (body["name"], body["broadcast"]) == ("lab-wifi-2", False)
    assert "enable" not in body
    assert fake.ssids["ssid-fake-1"]["name"] == "lab-wifi-2"


async def test_turning_an_ssid_off_is_refused_before_anything_is_sent(fake):
    client = (await _adapter())._client
    await client.create_ssid(SITE, _freesdn_create())
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match="per access point"):
        await client.update_ssid(SITE, "ssid-fake-1", {"enable": False}, wlan_id=GROUP)
    assert len(fake.sent) == sent


async def test_a_new_key_keeps_the_ssids_wpa_version(fake):
    client = (await _adapter())._client
    await client.create_ssid(
        SITE, _freesdn_create(security=3, pskSetting={"securityKey": "test-key-1"})
    )
    fake.ssids["ssid-fake-1"]["pskSetting"]["versionPsk"] = 3  # WPA/WPA2, set elsewhere

    await client.update_ssid(
        SITE, "ssid-fake-1", {"pskSetting": {"securityKey": "test-key-2"}}, wlan_id=GROUP
    )

    psk = fake.sent[-1][2]["pskSetting"]
    assert (psk["securityKey"], psk["versionPsk"], psk["encryptionPsk"]) == ("test-key-2", 3, 3)


async def test_wpa2_wpa3_turns_pmf_off_into_capable(fake):
    """6.3 refuses WPA2-PSK/WPA3-SAE (versionPsk 4) with PMF off (-33254); the web UI
    makes it PMF capable."""
    client = (await _adapter())._client

    await client.create_ssid(
        SITE, _freesdn_create(security=3, pskSetting={"versionPsk": 4, "securityKey": "k-1"})
    )

    assert fake.sent[-1][2]["pmfMode"] == 2
    assert fake.ssids["ssid-fake-1"]["pmfMode"] == 2


async def test_a_change_to_wpa2_wpa3_turns_pmf_off_into_capable(fake):
    client = (await _adapter())._client
    await client.create_ssid(SITE, _freesdn_create(security=3, pskSetting={"securityKey": "k"}))

    await client.update_ssid(SITE, "ssid-fake-1", {"pskSetting": {"versionPsk": 4}}, wlan_id=GROUP)

    body = fake.sent[-1][2]
    assert (body["pskSetting"]["versionPsk"], body["pmfMode"]) == (4, 2)


async def test_a_change_to_wpa2_wpa3_keeps_pmf_that_is_required(fake):
    """A rename or a key change never weakens PMF: required stays required."""
    client = (await _adapter())._client
    await client.create_ssid(SITE, _freesdn_create(security=3, pskSetting={"securityKey": "k"}))
    fake.ssids["ssid-fake-1"]["pmfMode"] = 1  # set on the controller

    await client.update_ssid(
        SITE, "ssid-fake-1", {"name": "x", "pskSetting": {"versionPsk": 4}}, wlan_id=GROUP
    )

    assert fake.sent[-1][2]["pmfMode"] == 1


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"security": 0}, "open"),
        ({"security": 3, "pskSetting": {"versionPsk": 1}}, "wpa_personal"),
        ({"security": 3, "pskSetting": {"versionPsk": 2}}, "wpa2_personal"),
        ({"security": 3, "pskSetting": {"versionPsk": 3}}, "wpa_wpa2_personal"),
        ({"security": 3, "pskSetting": {"versionPsk": 4}}, "wpa2_wpa3_personal"),
        ({"security": 2}, "wpa2_enterprise"),
        ({"security": 4}, "ppsk"),
        ({"security": 5}, "ppsk"),
    ],
    ids=["open", "wpa", "wpa2", "wpa-wpa2", "wpa2-wpa3", "enterprise", "ppsk", "ppsk-radius"],
)
def test_the_reader_names_security_as_the_6_3_web_ui_does(raw, expected):
    """Security 2 is WPA-Enterprise on Omada and was read as WPA/WPA2 personal, so a
    rename in FreeSDN sent an enterprise SSID as a personal one (lab 6.3.0.111 web UI,
    2026-12-15). PPSK read as enterprise; it reads as ppsk, which an SSID write refuses
    (SORT row 60)."""
    assert OmadaAdapter._normalize_ssid({"id": "s", "name": "n", **raw}).security == expected


def test_the_reader_finds_the_6_3_vlan():
    """6.3 keeps the VLAN as ``vlanSetting.customConfig.vlanId``; read as none, a rename
    sent the SSID's VLAN off."""
    row = {
        "id": "s",
        "name": "n",
        "vlanEnable": True,
        "vlanSetting": {
            "mode": 1,
            "customConfig": {"vlanId": 100, "vlanPoolIds": "100"},
            "currentVlanIds": "100",
        },
    }

    assert OmadaAdapter._normalize_ssid(row).vlan_id == 100


def test_the_reader_takes_the_6_3_on_off():
    """6.3's row says ``ssidEnable``; read as on, an SSID off on the controller showed on
    in FreeSDN."""
    row = {"id": "s", "name": "n", "ssidEnable": False}

    assert OmadaAdapter._normalize_ssid(row).enabled is False
