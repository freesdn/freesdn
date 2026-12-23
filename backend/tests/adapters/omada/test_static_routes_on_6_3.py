"""Omada 6.3's static routes (lab 6.3.0.111, 2026-12-15).

6.3 lists them paged at ``setting/transmission/staticRoutings`` and makes one by POST there
with ``name``, ``status``, ``destinations`` (CIDRs), ``routeType`` (0 by ``nextHopIp``, 1
out of ``interfaceId`` with ``interfaceType`` 0) and ``metric`` (0-15). It answers no id,
drops the interface of a next-hop route, answers "Success" to another key and drops it,
and changes a route only whole, by PUT (PATCH -1600, a partial PUT -1001). FreeSDN read
and wrote ``routing/static``, which 6.3 answers with -1600, and its reader looked for
field names 6.3 does not use."""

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

HOME = f"{SETTING}/transmission/staticRoutings"
OLDER = f"{SETTING}/routing/static"
WAN = "1_7005dbf15d00491c"
#: The lab's 6.3.0.111, for an interface route without the key (2026-12-22).
NEXT_HOP_REQUIRED = -34297


class FakeStaticRouteController(FakeProfilesController):
    """A 6.3 controller's static routes, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.routes: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True
        self.takes_no_hop = False  # 5.15 does

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path == HOME:
            return _ok(_page([copy.deepcopy(r) for r in self.routes.values()], params))
        if self.older and path == OLDER:
            return _ok({"data": [{"id": "old-1", "name": "older", "dest": "10.1.0.0"}]})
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
        if body.get("routeType") == 1 and "nextHopIp" not in body and not self.takes_no_hop:
            return _err(
                NEXT_HOP_REQUIRED,
                "Next Hop is required when Interface is a WAN port and the connection type "
                "is Dynamic IP or Static IP.",
            )
        rid = path.rsplit("/", 1)[1] if method == "PUT" else f"sr-{len(self.routes) + 1}"
        if any(r["name"] == body["name"] and r["id"] != rid for r in self.routes.values()):
            return _err(-33006, "This name already exists in this site.")
        row = {k: v for k, v in body.items() if k not in ("bogus",)}
        if body.get("routeType") == 0:
            row.pop("interfaceId", None)
            row["interfaceType"] = None
        if not self.keeps:
            row["metric"] = 15
        self.routes[rid] = {"id": rid, "site": SITE, "resource": 0, **row}
        return _ok(None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeStaticRouteController:
    ctrl = FakeStaticRouteController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeStaticRouteController:
    ctrl = FakeStaticRouteController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _hop(**extra: Any) -> dict[str, Any]:
    return {
        "name": "lab",
        "destinations": ["10.77.0.0/16"],
        "nextHopIp": "192.0.2.1",
        **extra,
    }


HOP = {
    "name": "lab",
    "status": True,
    "destinations": ["10.77.0.0/16"],
    "metric": 0,
    "routeType": 0,
    "nextHopIp": "192.0.2.1",
}


async def test_a_route_is_made_changed_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_static_route(SITE, _hop())
    assert made == {"id": "sr-1"}
    assert fake.sent[-1] == ("POST", HOME, HOP)

    await client.update_static_route(SITE, "sr-1", {"metric": 5})
    assert fake.sent[-1] == ("PUT", f"{HOME}/sr-1", {**HOP, "metric": 5})

    await client.delete_static_route(SITE, "sr-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/sr-1")
    assert fake.routes == {}


async def test_a_route_changes_between_next_hop_and_interface(fake):
    client = (await _adapter())._client
    await client.create_static_route(SITE, _hop())

    await client.update_static_route(SITE, "sr-1", {"routeType": 1, "interfaceId": WAN})
    assert fake.sent[-1][2] == {
        **HOP,
        "routeType": 1,
        "nextHopIp": "",
        "interfaceId": WAN,
        "interfaceType": 0,
    }

    await client.update_static_route(SITE, "sr-1", {"routeType": 0, "nextHopIp": "192.0.2.9"})
    assert fake.sent[-1][2] == {**HOP, "nextHopIp": "192.0.2.9"}


@pytest.mark.parametrize(
    ("config", "why"),
    [
        (
            {"name": "n", "destination": "10.1.0.0", "subnetMask": "255.255.0.0"},
            "it named destination, subnetMask",
        ),
        (_hop(interfaceId=WAN), "drops the interfaceId of a next-hop route"),
        (_hop(nextHopIp=""), "needs nextHopIp"),
        (_hop(routeType=1), "has no nextHopIp"),
        ({**_hop(routeType=1), "nextHopIp": ""}, "needs interfaceId"),
        (
            {**_hop(routeType=1, interfaceId=WAN, interfaceType=1), "nextHopIp": ""},
            "interfaceType 0",
        ),
        (_hop(routeType=2), "routeType is 0"),
        (_hop(metric=16), "metric is 0 to 15"),
        (_hop(destinations=[]), "needs destinations"),
        (_hop(status=1), "status is true or false"),
        (_hop(name=""), "needs a name"),
    ],
)
async def test_a_route_6_3_would_refuse_or_drop_part_of_is_refused_first(fake, config, why):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_static_route(SITE, config)
    assert fake.sent == []


async def test_a_change_6_3_cannot_take_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_static_route(SITE, _hop())
    sent = len(fake.sent)

    for change, why in (
        ({}, "names what to change"),
        ({"interfaceId": WAN}, "drops the interfaceId"),
        ({"gateway": "192.0.2.2"}, "it named gateway"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_static_route(SITE, "sr-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_static_route(SITE, "sr-9", {"metric": 1})
    assert len(fake.sent) == sent


async def test_a_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: metric"):
        await client.create_static_route(SITE, _hop())


async def test_the_next_read_sees_each_write(fake):
    client = (await _adapter())._client
    assert await client.get_static_routes(SITE) == []

    await client.create_static_route(SITE, _hop())
    assert [r["name"] for r in await client.get_static_routes(SITE)] == ["lab"]
    await client.delete_static_route(SITE, "sr-1")
    assert await client.get_static_routes(SITE) == []


async def test_the_reader_takes_6_3s_field_names(fake):
    adapter = await _adapter()
    await adapter._client.create_static_route(
        SITE, _hop(destinations=["10.77.0.0/16", "10.80.1.0/24"], status=False)
    )

    (route,) = await adapter.get_static_routes()

    assert route["enabled"] is False
    assert route["destination"] == "10.77.0.0/16, 10.80.1.0/24"
    assert (route["gateway"], route["metric"]) == ("192.0.2.1", 0)


async def test_a_firmware_without_the_6_3_home_keeps_the_older_paths(older):
    client = (await _adapter())._client
    body = {"name": "n", "destination": "10.1.0.0", "gateway": "10.0.0.1"}

    assert [r["id"] for r in await client.get_static_routes(SITE)] == ["old-1"]
    await client.create_static_route(SITE, body)
    await client.update_static_route(SITE, "old-1", {"metric": 2})
    await client.delete_static_route(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/old-1", {"metric": 2}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]
