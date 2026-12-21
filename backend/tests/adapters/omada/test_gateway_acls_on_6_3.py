"""Omada 6.3's gateway ACLs (lab 6.3.0.111, 2026-12-15).

6.3 lists them paged at ``setting/firewall/acls`` with ``type=0`` (-1 "General error"
without it) and makes one by POST there with ``policy`` (0 deny, 1 permit), ``protocols``
(256 for all), ``sourceType`` / ``sourceIds``, ``destinationType`` / ``destinationIds`` and
``direction``. It answers no id, stores a rule sent without a direction as LAN to WAN,
answers "Success" to another key and drops it, and changes a rule only whole, by PUT
(PATCH -1600, a partial PUT -1001). FreeSDN read and wrote ``firewall/rules``, which 6.3
answers with -1600, and its reader looked for field names 6.3 does not use."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError, OmadaNotFoundError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_profile_reads_on_6_3 import SETTING, FakeProfilesController
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

HOME = f"{SETTING}/firewall/acls"
OLDER = f"{SETTING}/firewall/rules"
KEPT = {
    "name",
    "status",
    "policy",
    "protocols",
    "sourceType",
    "sourceIds",
    "destinationType",
    "destinationIds",
    "direction",
    "syslog",
    "stateMode",
    "states",
    "type",
}


class FakeAclController(FakeProfilesController):
    """A 6.3 controller's gateway ACLs, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.rules: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path == HOME:
            if params.get("type") != "0":
                return _err(-1, "General error.")
            return _ok(_page([copy.deepcopy(r) for r in self.rules.values()], params))
        if self.older and path == OLDER:
            return _ok({"data": [{"id": "old-1", "name": "older", "action": "drop"}]})
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        if self.older:
            return _ok(None) if path.startswith(OLDER) else _err(*UNSUPPORTED)
        if not path.startswith(HOME):
            return super().write(method, path, body)
        if method == "PATCH":
            return _err(*UNSUPPORTED)
        if method == "DELETE":
            self.rules.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        rid = path.rsplit("/", 1)[1] if method == "PUT" else f"acl-{len(self.rules) + 1}"
        if any(r["name"] == body["name"] and r["id"] != rid for r in self.rules.values()):
            return _err(-33006, "This name already exists in this site.")
        row = {k: v for k, v in body.items() if k in KEPT}
        row.setdefault("direction", {"lanToWan": True})
        if not self.keeps:
            row["syslog"] = False
        index = self.rules[rid]["index"] if rid in self.rules else len(self.rules) + 1
        self.rules[rid] = {"id": rid, "index": index, "entryId": 7, "resource": 0, **row}
        return _ok(None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeAclController:
    ctrl = FakeAclController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeAclController:
    ctrl = FakeAclController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


LAN_TO_LAN = {"lanToLan": True}


def _rule(**extra: Any) -> dict[str, Any]:
    """A rule as a caller sends it; a key given None is left out."""
    base = {
        "name": "lab",
        "policy": 0,
        "sourceType": 0,
        "sourceIds": ["net-1"],
        "destinationType": 1,
        "destinationIds": ["grp-1"],
        "direction": LAN_TO_LAN,
    }
    return {k: v for k, v in {**base, **extra}.items() if v is not None}


RULE = {
    "name": "lab",
    "status": True,
    "policy": 0,
    "protocols": [256],
    "syslog": False,
    "type": 0,
    "sourceType": 0,
    "sourceIds": ["net-1"],
    "destinationType": 1,
    "destinationIds": ["grp-1"],
    "direction": {"lanToWan": False, "lanToLan": True, "wanInIds": [], "vpnInIds": []},
}


async def test_a_rule_is_made_changed_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_firewall_rule(SITE, _rule())
    assert made == {"id": "acl-1"}
    assert fake.sent[-1] == ("POST", HOME, RULE)

    await client.update_firewall_rule(SITE, "acl-1", {"policy": 1, "protocols": [6, 17]})
    assert fake.sent[-1] == ("PUT", f"{HOME}/acl-1", {**RULE, "policy": 1, "protocols": [6, 17]})
    assert fake.rules["acl-1"]["index"] == 1

    await client.delete_firewall_rule(SITE, "acl-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/acl-1")
    assert fake.rules == {}


async def test_states_go_with_state_mode_1_and_go_away_with_mode_0(fake):
    client = (await _adapter())._client

    await client.create_firewall_rule(SITE, _rule(stateMode=1, states={"new": True}))
    states = {"new": True, "established": False, "invalid": False, "related": False}
    assert fake.sent[-1][2] == {**RULE, "stateMode": 1, "states": states}

    await client.update_firewall_rule(SITE, "acl-1", {"stateMode": 0})
    assert fake.sent[-1][2] == {**RULE, "stateMode": 0}


async def test_a_change_of_one_state_keeps_the_others(fake):
    client = (await _adapter())._client
    await client.create_firewall_rule(SITE, _rule(stateMode=1, states={"established": True}))

    await client.update_firewall_rule(SITE, "acl-1", {"states": {"related": True}})

    states = {"new": False, "established": True, "invalid": False, "related": True}
    assert fake.sent[-1][2] == {**RULE, "stateMode": 1, "states": states}


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({**_rule(), "action": "allow", "ipSec": 0}, "it named action, ipSec"),
        (_rule(direction=None), "stores one without it as LAN to WAN"),
        (_rule(direction={}), "matches no traffic"),
        (_rule(direction={"lanToLan": True, "lanToWan": True}), "has no other direction"),
        (_rule(direction={"lanToWan": True, "wanIn": ["w"]}), "direction takes no wanIn"),
        (_rule(policy=None), "policy is 0"),
        (_rule(policy=2), "policy is 0"),
        (_rule(protocols=[256, 6]), "protocols are IP protocol numbers"),
        (_rule(protocols=[]), "protocols are IP protocol numbers"),
        (_rule(sourceIds=[]), "needs sourceIds"),
        (_rule(destinationType=3), "destinationType is 0"),
        (_rule(states={"new": True}), "states go with stateMode 1"),
        (_rule(stateMode=1), "names its states"),
        (_rule(stateMode=1, states={"new": False}), "names its states"),
        (_rule(syslog="yes"), "status and syslog are true or false"),
        (_rule(name=""), "needs a name"),
    ],
)
async def test_a_rule_6_3_would_refuse_drop_or_change_is_refused_first(fake, config, why):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_firewall_rule(SITE, config)
    assert fake.sent == []


async def test_a_change_6_3_cannot_take_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_firewall_rule(SITE, _rule())
    sent = len(fake.sent)

    for change, why in (
        ({}, "names what to change"),
        ({"action": "allow"}, "it named action"),
        ({"direction": {}}, "matches no traffic"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_firewall_rule(SITE, "acl-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_firewall_rule(SITE, "acl-9", {"policy": 1})
    assert len(fake.sent) == sent


async def test_a_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: syslog"):
        await client.create_firewall_rule(SITE, _rule(syslog=True))


async def test_the_next_read_sees_each_write(fake):
    client = (await _adapter())._client
    assert await client.get_firewall_rules(SITE) == []

    await client.create_firewall_rule(SITE, _rule())
    assert [r["name"] for r in await client.get_firewall_rules(SITE)] == ["lab"]
    await client.delete_firewall_rule(SITE, "acl-1")
    assert await client.get_firewall_rules(SITE) == []


async def test_the_reader_takes_6_3s_rows(fake):
    adapter = await _adapter()
    await adapter._client.create_firewall_rule(
        SITE, _rule(protocols=[6, 17], syslog=True, status=False)
    )

    (rule,) = await adapter.get_firewall_rules()

    assert rule["enabled"] is False
    assert (rule["action"], rule["protocol"], rule["log"]) == ("drop", "tcp, udp", True)
    assert (rule["src_type"], rule["src_ip_group_id"]) == ("network", "net-1")
    assert (rule["dst_type"], rule["dst_ip_group_id"]) == ("ipGroup", "grp-1")
    assert (rule["direction"], rule["index"]) == ("lan_to_lan", 1)


async def test_a_firmware_without_the_6_3_home_keeps_the_older_paths(older):
    client = (await _adapter())._client
    body = {"name": "n", "action": "drop"}

    assert [r["id"] for r in await client.get_firewall_rules(SITE)] == ["old-1"]
    await client.create_firewall_rule(SITE, body)
    await client.update_firewall_rule(SITE, "old-1", {"action": "accept"})
    await client.delete_firewall_rule(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/old-1", {"action": "accept"}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]


async def test_a_rule_read_back_with_its_type_0_is_taken(fake):
    """Row 122: a rule as read back names its type 0, and sent back it was refused as
    another key; another type is still refused."""
    client = (await _adapter())._client
    await client.create_firewall_rule(SITE, _rule(type=0))

    await client.update_firewall_rule(SITE, "acl-1", {"type": 0, "status": False})

    assert fake.sent[-1] == ("PUT", f"{HOME}/acl-1", {**RULE, "status": False})
    sent = len(fake.sent)
    with pytest.raises(OmadaApiError, match="type 0, not 1"):
        await client.update_firewall_rule(SITE, "acl-1", {"type": 1})
    assert len(fake.sent) == sent
