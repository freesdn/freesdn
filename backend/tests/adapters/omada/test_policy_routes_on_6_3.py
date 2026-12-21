"""Omada 6.3's policy routes and its 1:1 NAT list (lab 6.3.0.111, 2026-12-15).

6.3 lists policy routes paged at ``setting/transmission/policyRoutings`` and makes one by
POST there with ``protocols``, ``sourceType`` / ``sourceIds``, ``destinationType`` /
``destinationIds``, the WAN port ``interfaceId`` (``interfaceType`` 0) and
``backupInterface``. It answers no id, answers "Success" to another key and drops it,
stores ``interfaceIds`` as none on a site with one WAN, and changes a route only whole, by
PUT (PATCH -1600, a partial PUT -1001). FreeSDN read and wrote
``transmission/policyRouting`` and read 1:1 NAT at ``transmission/oneToOneNat``, which 6.3
answers with -1600; 6.3 lists 1:1 NAT paged at ``transmission/otonats``."""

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

HOME = f"{SETTING}/transmission/policyRoutings"
OLDER = f"{SETTING}/transmission/policyRouting"
NAT = f"{SETTING}/transmission/otonats"
NAT_OLDER = f"{SETTING}/transmission/oneToOneNat"
WAN = "1_7005dbf15d00491c"
KEPT = {
    "name",
    "status",
    "protocols",
    "sourceType",
    "sourceIds",
    "destinationType",
    "destinationIds",
    "interfaceType",
    "interfaceId",
    "backupInterface",
}


class FakePolicyRouteController(FakeProfilesController):
    """A 6.3 controller's policy routes and 1:1 NAT list, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.routes: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path == HOME:
            return _ok(_page([copy.deepcopy(r) for r in self.routes.values()], params))
        if not self.older and path == NAT:
            return _ok(_page([{"id": "nat-1", "name": "nat", "dmz": False}], params))
        if self.older and path == OLDER:
            return _ok({"data": [{"id": "old-1", "name": "older", "wanInterface": "wan1"}]})
        if self.older and path == NAT_OLDER:
            return _ok({"data": [{"id": "old-nat", "name": "older"}]})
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
            self.routes.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        rid = path.rsplit("/", 1)[1] if method == "PUT" else f"pr-{len(self.routes) + 1}"
        if any(r["name"] == body["name"] and r["id"] != rid for r in self.routes.values()):
            return _err(-33006, "This name already exists in this site.")
        row = {k: v for k, v in body.items() if k in KEPT}
        if not self.keeps:
            row["backupInterface"] = True
        index = self.routes[rid]["index"] if rid in self.routes else len(self.routes) + 1
        self.routes[rid] = {"id": rid, "index": index, "interfaceIds": None, **row}
        return _ok(None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakePolicyRouteController:
    ctrl = FakePolicyRouteController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakePolicyRouteController:
    ctrl = FakePolicyRouteController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _route(**extra: Any) -> dict[str, Any]:
    """A route as a caller sends it; a key given None is left out."""
    base = {
        "name": "lab",
        "sourceType": 0,
        "sourceIds": ["net-1"],
        "destinationType": 1,
        "destinationIds": ["grp-1"],
        "interfaceId": WAN,
    }
    return {k: v for k, v in {**base, **extra}.items() if v is not None}


ROUTE = {
    "name": "lab",
    "status": True,
    "protocols": [256],
    "interfaceType": 0,
    "interfaceId": WAN,
    "backupInterface": True,
    "sourceType": 0,
    "sourceIds": ["net-1"],
    "destinationType": 1,
    "destinationIds": ["grp-1"],
}


async def test_a_route_is_made_changed_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_policy_route(SITE, _route())
    assert made == {"id": "pr-1"}
    assert fake.sent[-1] == ("POST", HOME, ROUTE)

    await client.update_policy_route(SITE, "pr-1", {"status": False, "protocols": [17]})
    assert fake.sent[-1] == (
        "PUT",
        f"{HOME}/pr-1",
        {**ROUTE, "status": False, "protocols": [17]},
    )
    assert fake.routes["pr-1"]["index"] == 1

    await client.delete_policy_route(SITE, "pr-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/pr-1")
    assert fake.routes == {}


@pytest.mark.parametrize(
    ("config", "why"),
    [
        (
            {**_route(), "wanInterface": "wan1", "priority": 1},
            "it named priority, wanInterface",
        ),
        ({**_route(), "interfaceIds": [WAN]}, "it named interfaceIds"),
        ({**_route(), "interfaceType": 1}, "interfaceType 0, not 1"),
        (_route(interfaceId=None), "needs interfaceId"),
        (_route(protocols=[]), "protocols are IP protocol numbers"),
        (_route(protocols=[256, 6]), "protocols are IP protocol numbers"),
        (_route(sourceType=9), "sourceType is one of 0, 1, 2"),
        (_route(destinationType=3), "destinationType is one of"),
        (_route(destinationIds=[]), "needs destinationIds"),
        (_route(backupInterface="yes"), "status and backupInterface are true or false"),
        (_route(name=""), "needs a name"),
    ],
)
async def test_a_route_6_3_would_refuse_or_drop_part_of_is_refused_first(fake, config, why):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_policy_route(SITE, config)
    assert fake.sent == []


async def test_a_change_6_3_cannot_take_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_policy_route(SITE, _route())
    sent = len(fake.sent)

    for change, why in (
        ({}, "names what to change"),
        ({"interfaceIds": [WAN]}, "it named interfaceIds"),
        ({"protocols": []}, "protocols are IP protocol numbers"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_policy_route(SITE, "pr-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_policy_route(SITE, "pr-9", {"status": False})
    assert len(fake.sent) == sent


async def test_a_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: backupInterface"):
        await client.create_policy_route(SITE, _route(backupInterface=False))


async def test_the_next_read_sees_each_write(fake):
    client = (await _adapter())._client
    assert await client.list_policy_routes(SITE) == []

    await client.create_policy_route(SITE, _route())
    assert [r["name"] for r in await client.list_policy_routes(SITE)] == ["lab"]
    await client.delete_policy_route(SITE, "pr-1")
    assert await client.list_policy_routes(SITE) == []


async def test_the_1_to_1_nat_list_is_read_where_6_3_keeps_it(fake):
    client = (await _adapter())._client

    assert [r["id"] for r in await client.list_one_to_one_nat(SITE)] == ["nat-1"]


async def test_a_firmware_without_the_6_3_homes_keeps_the_older_paths(older):
    client = (await _adapter())._client
    body = {"name": "n", "wanInterface": "wan1"}

    assert [r["id"] for r in await client.list_policy_routes(SITE)] == ["old-1"]
    assert [r["id"] for r in await client.list_one_to_one_nat(SITE)] == ["old-nat"]
    await client.create_policy_route(SITE, body)
    await client.update_policy_route(SITE, "old-1", {"priority": 2})
    await client.delete_policy_route(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/old-1", {"priority": 2}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]


async def test_a_route_read_back_with_its_interface_type_0_is_taken(fake):
    """Row 122: a route as read back names interfaceType 0, and sent back it was
    refused as another key; another type is still refused."""
    client = (await _adapter())._client
    await client.create_policy_route(SITE, _route(interfaceType=0))

    await client.update_policy_route(SITE, "pr-1", {"interfaceType": 0, "status": False})

    assert fake.sent[-1] == ("PUT", f"{HOME}/pr-1", {**ROUTE, "status": False})
    sent = len(fake.sent)
    with pytest.raises(OmadaApiError, match="interfaceType 0, not 1"):
        await client.update_policy_route(SITE, "pr-1", {"interfaceType": 1})
    assert len(fake.sent) == sent
