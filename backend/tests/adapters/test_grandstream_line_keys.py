# SPDX-License-Identifier: AGPL-3.0-only
"""Grandstream line keys and P-value names, as the lab GXP2170 has them.

Found on the 27.01 lab (2026-12-09, GXP2170 firmware 1.0.11.106):

* ``configure_blf_keys`` wrote P323 / P301 / P302 / P305 with a stride of 6 and BLF as
  mode 2. On that phone P301-P305 are no setting at all and P323 is the mode of a
  multi-purpose key it does not have, so the call "succeeded" and no key changed. Even
  the right key P-values, written as config, are stored without changing a key. The
  phone's own web app saves the whole key table through ``api-save_mpk``; doing that
  made the PBX hold the phone's dialog subscription for the BLF extension.
* The key table and the config number the modes differently (BLF is 3 and 11).
* ``set_phone_config``'s "safe" list let P276 through as "default ringtone": the phone
  calls it security.ssh. P14 ("ringtone") is a network mask.
* ``get_phone_config`` masked ``P34`` but the phone answers ``34``, and the account 2-6
  SIP passwords were listed under the wrong numbers.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.grandstream.adapter import (
    _FORBIDDEN_P_VALUES,
    _SAFE_P_VALUE_ALLOWLIST,
    GrandstreamAdapter,
)
from app.adapters.grandstream.models import LineKeyConfig, LineKeyMode
from app.adapters.grandstream.provisioner import (
    LINE_KEY_CONFIG_MODES,
    LINE_KEY_TABLE_MODES,
    GrandstreamProvisioner,
    line_key_p_values,
)

MAC = "00:0b:82:11:22:33"


def _table() -> list[dict[str, Any]]:
    """The lab phone's key table at rest: six line keys, then 42 unused ones."""
    return [
        {
            "VKID": n,
            "TypeMode": 0 if n <= 6 else -1,
            "Account": n - 1 if n <= 6 else 0,
            "Description": "",
            "ValueName": "",
            "Priority": n - 1,
            "Locked": 0,
        }
        for n in range(1, 49)
    ]


class _Phone:
    """The phone's key API: the live table, and the whole-table save."""

    def __init__(self, *, refuse: bool = False, keeps: dict[int, dict] | None = None) -> None:
        self.table = _table()
        self.saved: list[list[dict[str, Any]]] = []
        self.calls: list[str] = []
        self.refuse = refuse
        self.keeps = keeps or {}

    async def get_line_keys(self) -> list[dict[str, Any]]:
        self.calls.append("get_line_keys")
        return [dict(row) for row in self.table]

    async def save_line_keys(self, rows: list[dict[str, Any]]) -> bool:
        self.calls.append("save_line_keys")
        self.saved.append([dict(row) for row in rows])
        if self.refuse:
            return False
        self.table = [dict(row) for row in rows]
        for number, fields in self.keeps.items():  # what the phone keeps instead
            self.table[number - 1].update(fields)
        return True

    async def set_config(self, *_a: Any, **_k: Any) -> bool:
        raise AssertionError("line keys go through the key API, not set_config")


def _adapter(phone: _Phone, monkeypatch: pytest.MonkeyPatch) -> GrandstreamAdapter:
    adapter = GrandstreamAdapter(host="192.168.0.2", username="admin", password="x")
    adapter._read_only = False

    async def _connect(_key: str) -> _Phone:
        return phone

    monkeypatch.setattr(adapter, "_get_or_connect", _connect)
    return adapter


BLF_7921 = LineKeyConfig(key_index=7, mode=LineKeyMode.BLF, value="7921", label="7921")


async def test_a_blf_key_is_saved_through_the_key_table(monkeypatch):
    phone = _Phone()
    result = await _adapter(phone, monkeypatch).configure_blf_keys(MAC, [BLF_7921], force=True)
    assert result.success, result.error
    sent = phone.saved[0]
    assert len(sent) == 48, "the phone's web app saves the whole table"
    assert sent[6] == {
        "VKID": 7,
        "TypeMode": 3,
        "Account": 0,
        "Description": "7921",
        "ValueName": "7921",
        "Priority": 6,
        "Locked": 0,
    }
    assert [r for i, r in enumerate(sent) if i != 6] == [
        r for i, r in enumerate(_table()) if i != 6
    ]
    assert result.data["before"] == _table(), "the table as it was, for the undo"


async def test_restore_puts_the_table_back(monkeypatch):
    phone = _Phone()
    adapter = _adapter(phone, monkeypatch)
    done = await adapter.configure_blf_keys(MAC, [BLF_7921], force=True)
    undone = await adapter.restore_line_keys(MAC, done.data["before"], force=True)
    assert undone.success, undone.error
    assert phone.table == _table()


async def test_restore_refuses_another_phones_table(monkeypatch):
    phone = _Phone()
    result = await _adapter(phone, monkeypatch).restore_line_keys(MAC, _table()[:12], force=True)
    assert not result.success and phone.saved == []


async def test_a_key_the_phone_keeps_differently_fails(monkeypatch):
    # The lab phone turns a shared line on key 7 into a plain line (keys past the
    # account count take no line modes).
    phone = _Phone(keeps={7: {"TypeMode": 0}})
    result = await _adapter(phone, monkeypatch).configure_blf_keys(MAC, [BLF_7921], force=True)
    assert not result.success and "[7]" in (result.error or "")
    assert result.data["before"] == _table()


async def test_a_refused_save_fails(monkeypatch):
    phone = _Phone(refuse=True)
    result = await _adapter(phone, monkeypatch).configure_blf_keys(MAC, [BLF_7921], force=True)
    assert "save_line_keys" in phone.calls
    assert result.success is False, "a refused line-key write reported success"


async def test_a_key_the_phone_does_not_have_is_not_saved(monkeypatch):
    phone = _Phone()
    key = LineKeyConfig(key_index=49, mode=LineKeyMode.BLF, value="7921")
    result = await _adapter(phone, monkeypatch).configure_blf_keys(MAC, [key], force=True)
    assert not result.success and phone.saved == []


async def test_a_mode_the_phone_does_not_offer_is_not_saved(monkeypatch):
    phone = _Phone()
    key = LineKeyConfig(key_index=7, mode=LineKeyMode.SPEED_DIAL_BLF, value="7921")
    result = await _adapter(phone, monkeypatch).configure_blf_keys(MAC, [key], force=True)
    assert not result.success and phone.calls == []


def test_the_two_mode_numberings_match_the_lab_phone():
    # Each saved through the key table on the lab phone, then read from the config.
    seen = {"none": (-1, "-1"), "line": (0, "0"), "speed_dial": (2, "10"), "blf": (3, "11"),
            "presence": (4, "12"), "dial_dtmf": (7, "15")}  # fmt: skip
    for mode, (table, config) in seen.items():
        assert LINE_KEY_TABLE_MODES[LineKeyMode(mode)] == table
        assert LINE_KEY_CONFIG_MODES[LineKeyMode(mode)] == config


@pytest.mark.parametrize(
    "key,p_values",
    [
        (1, ("P1363", "P1364", "P1465", "P1466")),
        (6, ("P1373", "P1374", "P1475", "P1476")),
        (7, ("P23800", "P23801", "P23802", "P23803")),
        (8, ("P23804", "P23805", "P23806", "P23807")),
        (48, ("P23964", "P23965", "P23966", "P23967")),
    ],
)
def test_key_p_values_are_the_phones_own(key, p_values):
    # pks.vpk.N.keyMode / account / description / value, read by alias on the phone.
    assert line_key_p_values(key) == p_values


def test_the_provisioning_file_gets_the_config_codes():
    p = GrandstreamProvisioner()._line_key_to_p_values(BLF_7921)
    assert p == {"P23800": "11", "P23801": "0", "P23802": "7921", "P23803": "7921"}


@pytest.mark.parametrize("key_index", [0, 49])
def test_the_provisioning_file_refuses_a_key_the_phone_does_not_have(key_index):
    key = LineKeyConfig(key_index=key_index, mode=LineKeyMode.BLF, value="7921")
    with pytest.raises(ValueError):
        GrandstreamProvisioner()._line_key_to_p_values(key)


def test_an_unoffered_mode_does_not_become_a_line_key():
    key = LineKeyConfig(key_index=7, mode=LineKeyMode.SPEED_DIAL_BLF, value="7921")
    with pytest.raises(ValueError):
        GrandstreamProvisioner()._line_key_to_p_values(key)


def test_the_safe_list_holds_no_network_or_security_setting():
    # P14 network.port.eth.1.mask.2, P276 security.ssh, P78 network.rtp.useRandomPort,
    # P79 account.1.codec.payloadType.dtmf, P331 phonebook.download.server (a URL).
    assert {"P14", "P276", "P78", "P79", "P331"}.isdisjoint(_SAFE_P_VALUE_ALLOWLIST)
    assert _SAFE_P_VALUE_ALLOWLIST.isdisjoint(_FORBIDDEN_P_VALUES)


def test_every_accounts_screen_label_is_on_the_safe_list_and_no_password():
    # By the lab GXP2170's own aliases (2026-12-09): P270 account.1.name, P417
    # account.2.name ... P817 account.6.name. configure_sip_account writes them; a label
    # it set on account 2 had no way back before.
    from app.adapters.grandstream.constants import MAX_SIP_ACCOUNT, sip_account_p_values

    for n in range(1, MAX_SIP_ACCOUNT + 1):
        keys = sip_account_p_values(n)
        assert keys["account_name"] in _SAFE_P_VALUE_ALLOWLIST, n
        assert keys["password"] in _FORBIDDEN_P_VALUES, n
    assert {"P417", "P517", "P617", "P717", "P817"} <= _SAFE_P_VALUE_ALLOWLIST


async def test_set_phone_config_refuses_the_ssh_switch(monkeypatch):
    phone = _Phone()
    result = await _adapter(phone, monkeypatch).set_phone_config(MAC, {"P276": "0"}, force=True)
    assert not result.success and phone.calls == []


@pytest.mark.parametrize("asked", ["P406", "406", "P806", "34", "P1359", "1359"])
async def test_a_password_read_is_masked_however_it_is_spelled(monkeypatch, asked):
    class _Reader:
        async def get_config(self, keys: list[str]) -> dict[str, str]:
            # The phone answers with the bare number it was asked about.
            return {k.removeprefix("P"): "secret-value" for k in keys}

    adapter = GrandstreamAdapter(host="192.168.0.2", username="admin", password="x")

    async def _connect(_key: str) -> _Reader:
        return _Reader()

    monkeypatch.setattr(adapter, "_get_or_connect", _connect)
    result = await adapter.get_phone_config(MAC, [asked, "P64"])
    assert result.data[asked.removeprefix("P")] == "***"
    assert result.data["64"] == "secret-value", "a plain setting is not masked"


def _provisioned(config: Any) -> dict[str, str]:
    """The P-values of the provisioning file the adapter makes for ``config``."""
    from xml.etree.ElementTree import fromstring

    provisioner = GrandstreamProvisioner(freesdn_provision_url="https://freesdn.example/prov")
    root = fromstring(provisioner.generate_config_xml(config))
    return {el.tag: el.text or "" for el in root.iter() if el.tag.startswith("P")}


def test_a_static_address_is_written_octet_by_octet():
    # network.port.eth.1.address.1-4 (P9-P12), mask P13-P16, gateway P17-P20, DNS 1
    # P21-P24, DNS 2 P25-P28: one whole address went into one octet before.
    from app.adapters.grandstream.models import PhoneConfig, PhoneNetworkConfig

    net = PhoneNetworkConfig(
        ip_mode="Static",
        static_ip="10.250.20.31",
        subnet_mask="255.255.255.0",
        gateway="10.250.20.1",
        dns1="9.9.9.9",
        dns2="1.1.1.1",
    )
    p = _provisioned(PhoneConfig(network=net))
    expected = [10, 250, 20, 31, 255, 255, 255, 0, 10, 250, 20, 1, 9, 9, 9, 9, 1, 1, 1, 1]
    assert [p[f"P{n}"] for n in range(9, 29)] == [str(n) for n in expected]
    assert p["P8"] == "1"


def test_a_bad_address_is_refused():
    from app.adapters.grandstream.models import PhoneConfig, PhoneNetworkConfig

    net = PhoneNetworkConfig(ip_mode="Static", static_ip="10.250.20")
    with pytest.raises(ValueError):
        _provisioned(PhoneConfig(network=net))


def test_the_vlans_go_to_the_phone_and_pc_ports():
    # Voice: network.port.eth.1.vlan.tag / priority (P51, P87); data: the PC port's
    # (P229, P230). The voice VLAN went to two DNS octets (P22, P23) before.
    from app.adapters.grandstream.models import PhoneConfig, PhoneNetworkConfig

    net = PhoneNetworkConfig(
        voice_vlan_id=20, voice_vlan_priority=5, data_vlan_id=30, data_vlan_priority=1
    )
    p = _provisioned(PhoneConfig(network=net))
    assert (p["P51"], p["P87"], p["P229"], p["P230"]) == ("20", "5", "30", "1")
    assert "P22" not in p and "P23" not in p


def test_volume_brightness_and_auto_provision_use_the_phones_settings():
    # audio.volume.ring P8352, lcd.backlight.brightness.active P334, provisioning.auto.mode
    # P194. Before: P145 (may DHCP replace the provisioning server), P726 (account 5's
    # voicemail number), P154 (nothing), P8465 (a BroadSoft setting).
    from app.adapters.grandstream.models import PhoneConfig

    p = _provisioned(PhoneConfig(ring_volume=3, lcd_brightness=80))
    assert (p["P8352"], p["P334"], p["P194"]) == ("3", "80", "1")
    assert not {"P145", "P726", "P154", "P8465"} & set(p)


class _Pusher(_Phone):
    """A phone that takes config writes and keeps what it was sent."""

    def __init__(self) -> None:
        super().__init__()
        self.config_writes: list[dict[str, str]] = []

    async def set_config(self, p_values: dict[str, str]) -> bool:  # type: ignore[override]
        self.config_writes.append(dict(p_values))
        return True


async def test_provision_pushes_what_the_file_says(monkeypatch):
    # The lab phone's brightness never changed while provision_phone reported a direct
    # push: the push left out the general settings the file carries.
    from app.adapters.grandstream.models import PhoneConfig

    phone = _Pusher()
    config = PhoneConfig(ring_volume=3, lcd_brightness=90, timezone="UTC", line_keys=[BLF_7921])
    result = await _adapter(phone, monkeypatch).provision_phone(MAC, config, force=True)
    assert result.success and result.data["direct_push"] is True, result.error
    pushed = phone.config_writes[0]
    assert (pushed["P8352"], pushed["P334"], pushed["P64"]) == ("3", "90", "UTC")
    assert "P23800" not in pushed, "keys go through the key API, not as P-values"
    assert phone.table[6]["TypeMode"] == 3, "the BLF key was saved through the key table"


async def test_a_sip_account_write_sends_only_the_account(monkeypatch):
    # It sent the network section too, whose IP mode defaults to DHCP (P8 = 0).
    phone = _Pusher()
    result = await _adapter(phone, monkeypatch).configure_sip_account(
        MAC, "10.250.0.16", "7921", "synthetic", account_index=1, force=True
    )
    assert result.success, result.error
    sent = phone.config_writes[0]
    assert "P8" not in sent and not {"P8352", "P334"} & set(sent)
    assert sent, "the account itself was written"
