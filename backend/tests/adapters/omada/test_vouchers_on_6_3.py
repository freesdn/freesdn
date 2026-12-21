"""Omada 6.3's hotspot vouchers (lab 6.3.0.111, 2026-12-15).

6.3 makes vouchers as a voucher group (``POST hotspot/sites/{site}/voucherGroups``, its web
UI's form fields), refuses a group name it already has (-42059), keeps limits from the
flat fields (``downLimitEnable`` / ``downLimit`` ...), and deletes one voucher at
``hotspot/sites/{site}/vouchers/{id}``. The paths FreeSDN used,
``sites/{site}/hotspot/vouchers``, answer -1600; FreeSDN sent its own field names as the
body, which no firmware takes."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada import client as client_mod
from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    FakeMailController,
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

GROUPS = f"/hotspot/sites/{SITE}/voucherGroups"
VOUCHERS = f"/hotspot/sites/{SITE}/vouchers"
OLD = f"/sites/{SITE}/hotspot/vouchers"
STAMP = "20261215-230000.000"
#: What the lab kept of a voucher group (its detail's keys).
KEPT = {"name", "description", "duration", "durationType", "type", "maxUsers", "logout"}
KEPT |= {"downLimitEnable", "downLimit", "upLimitEnable", "upLimit", "validityType"}
KEPT |= {"trafficLimitEnable", "trafficLimit", "trafficLimitFrequency", "applyToAllPortals"}
REQUIRED = ("name", "applyToAllPortals", "codeForm", "codeLength", "voucherValidityEnable")


class FakeVoucherController(FakeMailController):
    """A 6.3 controller's voucher groups and vouchers, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.groups: dict[str, dict[str, Any]] = {}
        self.vouchers: dict[str, dict[str, Any]] = {}
        self.drops: set[str] = set()
        self.made = 0

    def takes_write(self, path: str) -> bool:
        return path.startswith((GROUPS, VOUCHERS, OLD))

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path.startswith((GROUPS, VOUCHERS)) and self.older:
            return _err(*UNSUPPORTED)
        if path.startswith(GROUPS + "/"):
            group = self.groups.get(path.rsplit("/", 1)[1])
            return _ok(copy.deepcopy(group)) if group else _err(-1001, "Invalid request.")
        if path == VOUCHERS:
            return _ok(_page(list(self.vouchers.values()), params))
        if path == OLD:
            if not self.older:
                return _err(*UNSUPPORTED)
            return _ok({"data": list(self.vouchers.values())})
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.writes.append((method, path, copy.deepcopy(body)))
        if path.startswith((GROUPS, VOUCHERS)) and self.older:
            return _err(*UNSUPPORTED)
        if (method, path) == ("POST", GROUPS):
            missing = [k for k in REQUIRED if body.get(k) is None]
            if missing:
                return _err(-1001, f"Parameter [{missing[0]}] must not be null.")
            if "rateLimitId" in body:
                return _err(-33732, "The Rate Limit profile does not exist.")
            if any(g["name"] == body["name"] for g in self.groups.values()):
                return _err(-42059, "Duplicated voucher group name.")
            self.made += 1
            gid = f"vg-{self.made}"
            kept = {k: v for k, v in body.items() if k in KEPT and k not in self.drops}
            for k in self.drops & {"downLimitEnable", "upLimitEnable", "trafficLimitEnable"}:
                kept[k] = False
            self.groups[gid] = {"id": gid, "totalCount": body["amount"], **kept}
            for n in range(body["amount"]):
                vid = f"{gid}-v{n}"
                self.vouchers[vid] = {"id": vid, "code": f"{n:06d}", "duration": body["duration"]}
            return _ok({"id": gid})
        if method == "DELETE" and path.startswith(VOUCHERS + "/"):
            self.vouchers.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        if path.startswith(OLD):
            if not self.older:
                return _err(*UNSUPPORTED)
            if method == "DELETE":
                self.vouchers.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        return super().write(method, path, body)


@pytest.fixture(autouse=True)
def _fixed_stamp(monkeypatch: pytest.MonkeyPatch) -> None:
    # raising=False: the tests are also run against code from before the stamp, and must
    # fail there on what it sends, not on this fixture.
    monkeypatch.setattr(client_mod, "_voucher_stamp", lambda: STAMP, raising=False)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeVoucherController:
    ctrl = FakeVoucherController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeVoucherController:
    ctrl = FakeVoucherController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_a_freesdn_request_is_sent_as_a_6_3_voucher_group(fake):
    client = (await _adapter())._client

    made = await client.create_vouchers(SITE, {"quantity": 3, "duration_hours": 2, "note": "lobby"})

    assert fake.writes[-1] == (
        "POST",
        GROUPS,
        {
            "name": f"FreeSDN {STAMP}",
            "description": "lobby",
            "amount": 3,
            "codeLength": 6,
            "codeForm": [0],
            "type": 0,
            "maxUsers": 1,
            "logout": True,
            "durationType": 1,
            "duration": 120,
            "upTimeLimitEnable": False,
            "voucherValidityEnable": False,
            "validityType": 0,
            "applyToAllPortals": True,
            "portalIds": [],
            "downLimitEnable": False,
            "upLimitEnable": False,
            "trafficLimitEnable": False,
        },
    )
    assert made == {"id": "vg-1", "name": f"FreeSDN {STAMP}", "count": 3}
    assert len(fake.vouchers) == 3


async def test_speed_and_data_limits_go_in_the_flat_fields(fake):
    client = (await _adapter())._client

    await client.create_vouchers(
        SITE,
        {"quantity": 1, "speed_limit_down": 2048, "speed_limit_up": 512, "data_limit_mb": 100},
    )

    body = fake.writes[-1][2]
    assert (body["downLimitEnable"], body["downLimit"]) == (True, 2048)
    assert (body["upLimitEnable"], body["upLimit"]) == (True, 512)
    assert (body["trafficLimitEnable"], body["trafficLimit"]) == (True, 100)
    assert body["trafficLimitFrequency"] == 0
    assert "rateLimitId" not in body


async def test_a_limit_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.drops = {"downLimitEnable", "downLimit"}

    with pytest.raises(OmadaApiError, match="did not keep: downLimit, downLimitEnable"):
        await client.create_vouchers(SITE, {"quantity": 1, "speed_limit_down": 2048})


@pytest.mark.parametrize(
    ("drops", "unkept"),
    [
        ({"maxUsers"}, "maxUsers"),
        ({"type"}, "type"),
        ({"trafficLimitFrequency"}, "trafficLimitFrequency"),
        ({"description"}, "description"),
    ],
)
async def test_a_use_or_cap_rule_the_controller_did_not_keep_is_a_failure(fake, drops, unkept):
    """A code kept for more than one user, or a daily cap kept as a total one, lets more in
    than was asked."""
    client = (await _adapter())._client
    fake.drops = drops

    with pytest.raises(OmadaApiError, match=f"did not keep: {unkept}$"):
        await client.create_vouchers(SITE, {"quantity": 1, "data_limit_mb": 100, "note": "lobby"})


async def test_a_note_too_long_for_the_controller_is_refused_before_anything_is_sent(fake):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="at most 256 characters"):
        await client.create_vouchers(SITE, {"quantity": 1, "note": "x" * 257})
    assert fake.writes == []
    await client.create_vouchers(SITE, {"quantity": 1, "note": "x" * 256})
    assert fake.writes[-1][2]["description"] == "x" * 256


async def test_a_field_omada_vouchers_do_not_have_is_refused_before_anything_is_sent(fake):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="do not have: price"):
        await client.create_vouchers(SITE, {"quantity": 1, "price": 5})
    assert fake.writes == []


async def test_the_next_voucher_read_sees_the_new_vouchers(fake):
    client = (await _adapter())._client
    assert await client.get_vouchers(SITE) == []

    await client.create_vouchers(SITE, {"quantity": 2})

    assert len(await client.get_vouchers(SITE)) == 2


async def test_one_voucher_is_deleted_where_6_3_keeps_it(fake):
    client = (await _adapter())._client
    await client.create_vouchers(SITE, {"quantity": 2})
    first = (await client.get_vouchers(SITE))[0]["id"]

    await client.delete_voucher(SITE, first)

    assert fake.writes[-1] == ("DELETE", f"{VOUCHERS}/{first}", None)
    assert [v["id"] for v in await client.get_vouchers(SITE)] == ["vg-1-v1"]


async def test_older_firmware_keeps_its_voucher_paths(older):
    client = (await _adapter())._client
    older.vouchers = {"old-1": {"id": "old-1", "code": "123456"}}

    await client.create_vouchers(SITE, {"quantity": 1, "duration_hours": 24})
    await client.delete_voucher(SITE, "old-1")

    sent = [w for w in older.writes if w[1].startswith(OLD)]
    assert sent == [
        ("POST", OLD, {"quantity": 1, "duration_hours": 24}),
        ("DELETE", f"{OLD}/old-1", None),
    ]
    assert older.vouchers == {}
