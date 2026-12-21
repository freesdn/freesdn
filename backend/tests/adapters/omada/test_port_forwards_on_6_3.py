"""Omada 6.3's port forwarding (lab 6.3.0.111, 2026-12-15).

6.3 lists the rules paged at ``setting/transmission/portForwardings`` and makes one by POST
there with ``name``, ``status``, ``dMZ``, ``externalPort``, ``forwardIp``, ``forwardPort``,
``protocol`` (0 all, 1 TCP, 2 UDP), ``from`` (0 any source, 1 ``limitedAddresses``) and
``interfaceWanPortId``; it answers no id, keeps ports as text, keeps ``limitedAddresses``
with ``from`` 0, answers "Success" to another key and drops it, and changes a rule only
whole, by PUT (PATCH -1600, a partial PUT -1001). A DMZ rule has no ports or protocol.
FreeSDN read and wrote ``transmission/portForwarding``, which 6.3 answers with -1600."""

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

HOME = f"{SETTING}/transmission/portForwardings"
OLDER = f"{SETTING}/transmission/portForwarding"
WAN = "1_7005dbf15d00491c"
KEYS = (
    "name",
    "status",
    "dMZ",
    "externalPort",
    "forwardIp",
    "forwardPort",
    "protocol",
    "from",
    "limitedAddresses",
    "interfaceWanPortId",
)


class FakePortForwardController(FakeProfilesController):
    """A 6.3 controller's port forwarding rules, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.rules: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path == HOME:
            return _ok(_page([copy.deepcopy(r) for r in self.rules.values()], params))
        # 6.3's home begins with the older path's name: match the older one exactly.
        if self.older and path == OLDER:
            return _ok({"data": [{"id": "old-1", "name": "older"}]})
        if self.older and path.startswith(OLDER + "/"):
            return _ok({"id": path.rsplit("/", 1)[1], "name": "older"})
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        if self.older:
            older_path = path == OLDER or path.startswith(OLDER + "/")
            return _ok(None) if older_path else _err(*UNSUPPORTED)
        if not path.startswith(HOME):
            return super().write(method, path, body)
        if method == "PATCH":
            return _err(*UNSUPPORTED)
        if method == "DELETE":
            self.rules.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        if not body.get("interfaceWanPortId"):
            return _err(-1001, "Invalid request parameters.")
        rid = path.rsplit("/", 1)[1] if method == "PUT" else f"pf-{len(self.rules) + 1}"
        if any(r["name"] == body["name"] and r["id"] != rid for r in self.rules.values()):
            return _err(-33006, "This name already exists in this site.")
        row: dict[str, Any] = dict.fromkeys(KEYS)
        row.update({k: v for k, v in body.items() if k in KEYS})
        for key in ("externalPort", "forwardPort"):
            if row[key] is not None:
                row[key] = str(row[key])
        if not self.keeps:
            row["forwardIp"] = "10.0.0.1"
        self.rules[rid] = {"id": rid, "site": SITE, "resource": 0, **row}
        return _ok(None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakePortForwardController:
    ctrl = FakePortForwardController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakePortForwardController:
    ctrl = FakePortForwardController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _rule(**extra: Any) -> dict[str, Any]:
    return {
        "name": "web",
        "externalPort": "8081",
        "forwardIp": "10.250.99.10",
        "forwardPort": "80",
        "interfaceWanPortId": [WAN],
        **extra,
    }


SENT = {
    "name": "web",
    "status": True,
    "dMZ": False,
    "externalPort": "8081",
    "forwardIp": "10.250.99.10",
    "forwardPort": "80",
    "protocol": 0,
    "from": 0,
    "interfaceWanPortId": [WAN],
}


async def test_a_rule_is_made_changed_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_port_forward(SITE, _rule())
    assert made == {"id": "pf-1"}
    assert fake.sent[-1] == ("POST", HOME, SENT)

    await client.update_port_forward(SITE, "pf-1", {"forwardPort": 8080, "protocol": 1})
    assert fake.sent[-1] == (
        "PUT",
        f"{HOME}/pf-1",
        {**SENT, "forwardPort": "8080", "protocol": 1},
    )

    await client.delete_port_forward(SITE, "pf-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/pf-1")
    assert fake.rules == {}


async def test_a_rule_is_read_in_the_6_3_list(fake):
    client = (await _adapter())._client
    await client.create_port_forward(SITE, _rule())

    assert [r["name"] for r in await client.list_port_forwards(SITE)] == ["web"]
    assert (await client.get_port_forward(SITE, "pf-1"))["externalPort"] == "8081"
    with pytest.raises(OmadaNotFoundError):
        await client.get_port_forward(SITE, "pf-9")


async def test_limited_sources_and_a_dmz_rule_take_6_3s_form(fake):
    client = (await _adapter())._client

    await client.create_port_forward(
        SITE, _rule(**{"from": 1, "limitedAddresses": ["10.9.0.0/16"]})
    )
    assert fake.sent[-1][2]["limitedAddresses"] == ["10.9.0.0/16"]

    await client.update_port_forward(SITE, "pf-1", {"from": 0})
    assert "limitedAddresses" not in fake.sent[-1][2]

    await client.update_port_forward(SITE, "pf-1", {"dMZ": True})
    sent = fake.sent[-1][2]
    assert sent["dMZ"] is True
    assert not {"externalPort", "forwardPort", "protocol"} & set(sent)


@pytest.mark.parametrize(
    ("config", "why"),
    [
        (
            {"name": "n", "wanInterface": "wan1", "internalIp": "10.0.0.2", "internalPort": 80},
            "it named internalIp, internalPort, wanInterface",
        ),
        (_rule(interfaceWanPortId=[]), "the WAN ports it forwards on"),
        ({k: v for k, v in _rule().items() if k != "interfaceWanPortId"}, "WAN ports"),
        (_rule(limitedAddresses=["10.9.0.0/16"]), "apply only with from 1"),
        (_rule(**{"from": 1}), "names limitedAddresses"),
        (_rule(**{"from": 2}), "from is 0"),
        (_rule(dMZ=True), "takes no externalPort, forwardPort"),
        (_rule(externalPort="80,443"), "a port or a range"),
        (_rule(protocol=3), "protocol is 0"),
        (_rule(status="on"), "status is true or false"),
        (_rule(forwardIp=""), "needs forwardIp"),
    ],
)
async def test_a_rule_6_3_would_refuse_or_keep_at_odds_is_refused_first(fake, config, why):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_port_forward(SITE, config)
    assert fake.sent == []


async def test_a_change_6_3_cannot_take_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_port_forward(SITE, _rule())
    sent = len(fake.sent)

    for change, why in (
        ({}, "names what to change"),
        ({"limitedAddresses": ["10.9.0.0/16"]}, "apply only with from 1"),
        ({"enabled": False}, "it named enabled"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_port_forward(SITE, "pf-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_port_forward(SITE, "pf-9", {"name": "x"})
    assert len(fake.sent) == sent


async def test_a_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: forwardIp"):
        await client.create_port_forward(SITE, _rule())


async def test_the_next_read_sees_each_write(fake):
    """The lab recording found the list left cached after a write."""
    client = (await _adapter())._client
    assert await client.list_port_forwards(SITE) == []

    await client.create_port_forward(SITE, _rule())
    assert (await client.get_port_forward(SITE, "pf-1"))["forwardPort"] == "80"
    await client.update_port_forward(SITE, "pf-1", {"forwardPort": "81"})
    assert (await client.get_port_forward(SITE, "pf-1"))["forwardPort"] == "81"
    await client.delete_port_forward(SITE, "pf-1")
    assert await client.list_port_forwards(SITE) == []


async def test_a_firmware_without_the_6_3_home_keeps_the_older_paths(older):
    client = (await _adapter())._client
    body = {"name": "n", "internalIp": "10.0.0.2"}

    assert await client.list_port_forwards(SITE) == [{"id": "old-1", "name": "older"}]
    await client.create_port_forward(SITE, body)
    await client.update_port_forward(SITE, "old-1", {"internalPort": 81})
    await client.delete_port_forward(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/old-1", {"internalPort": 81}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]


async def test_a_rule_stored_with_from_0_and_addresses_takes_a_status_change(fake):
    """Row 121: 6.3 keeps limitedAddresses sent with from 0; such a rule (made on the
    controller) could not take any change, as the merged rule was refused. Its own
    addresses go back as stored; a caller still cannot send them with from 0."""
    client = (await _adapter())._client
    await client.create_port_forward(SITE, _rule())
    fake.rules["pf-1"]["limitedAddresses"] = ["10.9.0.0/16"]

    await client.update_port_forward(SITE, "pf-1", {"status": False})

    sent = fake.sent[-1][2]
    assert (sent["from"], sent["status"]) == (0, False)
    assert sent["limitedAddresses"] == ["10.9.0.0/16"]
    with pytest.raises(OmadaApiError, match="apply only with from 1"):
        await client.update_port_forward(SITE, "pf-1", {"limitedAddresses": ["10.8.0.0/16"]})


async def test_an_edit_that_repeats_from_0_keeps_the_rules_own_addresses(fake):
    """12-17 evening logic review (Medium): an edit sending from 0 again beside a status
    change dropped the addresses the rule was stored with from the whole-rule write."""
    client = (await _adapter())._client
    await client.create_port_forward(SITE, _rule())
    fake.rules["pf-1"]["limitedAddresses"] = ["10.9.0.0/16"]

    await client.update_port_forward(SITE, "pf-1", {"from": 0, "status": False})

    assert fake.sent[-1][2]["limitedAddresses"] == ["10.9.0.0/16"]
