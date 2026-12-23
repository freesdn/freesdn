"""An Omada SSID's VLAN through an edit in FreeSDN (lab 6.3.0.111, 2026-12-23).

The controller names a custom VLAN twice, as ``customConfig.vlanId`` and in the texts
``vlanPoolIds`` and ``currentVlanIds``; the texts are what is in force, and they also hold
several VLANs or a range. FreeSDN read those as no VLAN and sent "VLAN off" with every
edit (now only with one of the VLAN: tests/api/test_network_controller_sync.py), and it
changed the number alone, which left the old VLAN in force. Both writes were answered
"Success"."""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.omada.adapter import OmadaAdapter
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE
from tests.adapters.omada.test_ssids_on_6_3 import (
    GROUP,
    FakeSsidController,
    _freesdn_create,
    fake,  # noqa: F401
)

SID = "ssid-fake-1"
ONE = {"mode": 1, "customConfig": {"vlanId": 100, "vlanPoolIds": "100"}, "currentVlanIds": "100"}
POOL = {"mode": 1, "customConfig": {"vlanPoolIds": "10,20"}, "currentVlanIds": "10,20"}
RANGE = {"mode": 1, "customConfig": {"vlanPoolIds": "10-12"}, "currentVlanIds": "10-12"}
BY_NETWORK = {"mode": 2, "networkConfig": {"networkIds": ["net-fake-1"]}, "currentVlanIds": "10"}
#: Left by an edit of FreeSDN up to 27.01.0-beta.2: 200 was asked, 100 is in force.
HALF = {"mode": 1, "customConfig": {"vlanId": 200, "vlanPoolIds": "100"}, "currentVlanIds": "100"}
HALF_POOL = {
    "mode": 1,
    "customConfig": {"vlanId": 200, "vlanPoolIds": "10,20"},
    "currentVlanIds": "10,20",
}
UNREAD = pytest.mark.parametrize(
    "setting",
    [POOL, RANGE, BY_NETWORK, HALF_POOL],
    ids=["several", "range", "by-network", "several-beside-a-number"],
)


async def _edit(ctrl: FakeSsidController, setting: dict[str, Any], **vlan: Any) -> dict[str, Any]:
    """Rename an SSID that has ``setting``, as the WiFi page's route sends it."""
    client = (await _adapter())._client
    await client.create_ssid(SITE, _freesdn_create())
    ctrl.ssids[SID] |= {"vlanEnable": True, "vlanSetting": setting}
    config = {"name": "renamed", "broadcast": True, "security": 0, "band": 3, **vlan}
    await client.update_ssid(SITE, SID, config, wlan_id=GROUP)
    return ctrl.ssids[SID]


@UNREAD
async def test_a_rename_keeps_a_vlan_freesdn_cannot_read(fake, setting):  # noqa: F811
    row = await _edit(fake, setting)

    assert (row["name"], row["vlanEnable"], row["vlanSetting"]) == ("renamed", True, setting)


@UNREAD
async def test_turning_such_a_vlan_off_is_still_sent(fake, setting):  # noqa: F811
    row = await _edit(fake, setting, vlanEnable=False)

    assert (row["vlanEnable"], row["vlanSetting"]["mode"]) == (False, 0)


@pytest.mark.parametrize(
    "setting",
    [ONE, POOL, HALF, HALF_POOL],
    ids=["one-vlan", "several", "left-by-an-older-version", "several-beside-a-number"],
)
async def test_a_new_vlan_is_the_one_in_force(fake, setting):  # noqa: F811
    row = await _edit(fake, setting, vlanEnable=True, vlanId=200)

    assert row["vlanEnable"] is True
    assert row["vlanSetting"] == {
        "mode": 1,
        "customConfig": {"vlanId": 200, "vlanPoolIds": "200"},
        "currentVlanIds": "200",
    }
    assert OmadaAdapter._normalize_ssid(row).vlan_id == 200


async def test_a_vlan_on_an_ssid_without_one(fake):  # noqa: F811
    client = (await _adapter())._client
    await client.create_ssid(SITE, _freesdn_create())

    await client.update_ssid(SITE, SID, {"vlanEnable": True, "vlanId": 30}, wlan_id=GROUP)

    assert fake.ssids[SID]["vlanEnable"] is True
    assert fake.ssids[SID]["vlanSetting"]["currentVlanIds"] == "30"


@pytest.mark.parametrize(
    ("setting", "vlan_id"),
    [
        (ONE, 100),
        (HALF, 100),
        (HALF_POOL, None),
        (POOL, None),
        (RANGE, None),
        (BY_NETWORK, None),
        ({"mode": 0}, None),
    ],
    ids=[
        "one",
        "left-by-an-older-version",
        "several-beside-a-number",
        "several",
        "range",
        "by-network",
        "none",
    ],
)
def test_the_reader_gives_the_vlan_in_force(setting, vlan_id):
    row = {"id": "s", "name": "n", "vlanEnable": setting["mode"] != 0, "vlanSetting": setting}

    assert OmadaAdapter._normalize_ssid(row).vlan_id == vlan_id
