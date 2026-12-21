"""Omada 6.3's rate limit profiles (lab 6.3.0.111, 2026-12-15).

6.3 makes one by ``POST setting/profiles/rateLimits`` with ``name``, ``downLimitEnable``,
``downLimit``, ``upLimitEnable`` and ``upLimit`` (Kbps) and answers ``{"id": ...}``; it
changes one only whole, by PATCH at ``rateLimits/{id}`` (a partial body -1001, a PUT
-1600), and deletes it there. A limit is read back only while its switch is on. The web
UI's unit (``downLimitUnit``) is dropped: a 5 sent as Mbps is kept as 5 (Kbps). A name
the site has answers -33733; FreeSDN's ``downKbps`` / ``upKbps`` -1001. FreeSDN wrote to
``profiles/rateLimit``, which 6.3 answers with -1600."""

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
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

HOME = f"{SETTING}/profiles/rateLimits"
OLDER = f"{SETTING}/profiles/rateLimit"
KEYS = ("name", "downLimitEnable", "downLimit", "upLimitEnable", "upLimit")


class FakeRateLimitController(FakeProfilesController):
    """A 6.3 controller's rate limit profiles, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.profiles: dict[str, dict[str, Any]] = {
            "rl-default": {
                "id": "rl-default",
                "name": "Default",
                "isDefault": True,
                "downLimitEnable": False,
                "upLimitEnable": False,
            }
        }
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path == HOME:
            return _ok([copy.deepcopy(p) for p in self.profiles.values()])
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        if self.older:
            return _ok(None) if path.startswith(OLDER) else _err(*UNSUPPORTED)
        if not path.startswith(HOME):
            return super().write(method, path, body)
        if method == "PUT":
            return _err(*UNSUPPORTED)
        if method == "DELETE":
            self.profiles.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        missing = [k for k in ("name", "downLimitEnable", "upLimitEnable") if body.get(k) is None]
        if missing:
            return _err(-1001, "".join(f"{k} should not be null\n" for k in missing))
        pid = path.rsplit("/", 1)[1] if method == "PATCH" else f"rl-{len(self.profiles)}"
        if any(p["name"] == body["name"] and p["id"] != pid for p in self.profiles.values()):
            return _err(-33733, "This Rate Limit profile already exists.")
        row: dict[str, Any] = {"id": pid, "isDefault": False}
        for key in KEYS:
            if key in body and not (key.endswith("Limit") and not body[f"{key}Enable"]):
                row[key] = body[key]
        if not self.keeps and "downLimit" in row:
            row["downLimit"] = 1
        self.profiles[pid] = row
        return _ok({"id": pid} if method == "POST" else None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeRateLimitController:
    ctrl = FakeRateLimitController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeRateLimitController:
    ctrl = FakeRateLimitController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _limit(**extra: Any) -> dict[str, Any]:
    return {
        "name": "guests",
        "downLimitEnable": True,
        "downLimit": 2048,
        "upLimitEnable": False,
        **extra,
    }


async def test_a_rate_limit_is_made_changed_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_rate_limit_profile(SITE, _limit())
    assert made == {"id": "rl-1"}
    assert fake.sent[-1] == ("POST", HOME, _limit())

    await client.update_rate_limit_profile(SITE, "rl-1", {"upLimitEnable": True, "upLimit": 512})
    assert fake.sent[-1] == (
        "PATCH",
        f"{HOME}/rl-1",
        {**_limit(), "upLimitEnable": True, "upLimit": 512},
    )

    await client.delete_rate_limit_profile(SITE, "rl-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/rl-1")
    assert list(fake.profiles) == ["rl-default"]


async def test_turning_a_limit_off_takes_its_value_with_it(fake):
    """6.3 reads a limit back only while its switch is on."""
    client = (await _adapter())._client
    await client.create_rate_limit_profile(SITE, _limit())

    await client.update_rate_limit_profile(SITE, "rl-1", {"downLimitEnable": False})

    assert fake.sent[-1][2] == {"name": "guests", "downLimitEnable": False, "upLimitEnable": False}
    assert "downLimit" not in fake.profiles["rl-1"]


async def test_a_limit_named_while_its_switch_stays_off_is_refused_first(fake):
    """6.3 keeps a limit only while its switch is on: a change of the limit alone, on a
    profile whose switch is off, would be dropped while the write reads as done."""
    client = (await _adapter())._client
    await client.create_rate_limit_profile(SITE, _limit())
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match="upLimit is kept only while upLimitEnable is true"):
        await client.update_rate_limit_profile(SITE, "rl-1", {"upLimit": 512})
    assert len(fake.sent) == sent


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({"name": "n", "downKbps": 100, "upKbps": 50}, "it named downKbps, upKbps"),
        (_limit(downLimitUnit=1), "it named downLimitUnit"),
        (_limit(downLimit=0), "above 0"),
        (_limit(downLimit="2048"), "whole number"),
        (_limit(upLimit=512), "only while upLimitEnable is true"),
        (_limit(downLimitEnable=1), "true or false"),
        (_limit(upLimitEnable=True), "with upLimitEnable on needs upLimit"),
        ({"name": "n", "downLimitEnable": False}, "names upLimitEnable"),
        (_limit(name=""), "needs a name"),
    ],
)
async def test_a_rate_limit_6_3_would_drop_or_read_otherwise_is_refused_first(fake, config, why):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_rate_limit_profile(SITE, config)
    assert fake.sent == []


async def test_a_change_6_3_cannot_take_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_rate_limit_profile(SITE, _limit())
    sent = len(fake.sent)

    for change, why in (
        ({}, "names what to change"),
        ({"upLimitEnable": True}, "needs upLimit"),
        ({"downLimitUnit": 1}, "it named downLimitUnit"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_rate_limit_profile(SITE, "rl-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_rate_limit_profile(SITE, "rl-9", {"name": "x"})
    assert len(fake.sent) == sent


async def test_a_limit_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: downLimit"):
        await client.create_rate_limit_profile(SITE, _limit())


async def test_the_next_read_sees_the_new_profile(fake):
    client = (await _adapter())._client
    assert [p["name"] for p in await client.list_rate_limit_profiles(SITE)] == ["Default"]

    await client.create_rate_limit_profile(SITE, _limit())

    names = [p["name"] for p in await client.list_rate_limit_profiles(SITE)]
    assert names == ["Default", "guests"]


async def test_a_firmware_without_the_6_3_home_gets_the_callers_body(older):
    client = (await _adapter())._client
    body = {"name": "n", "downKbps": 100}

    await client.create_rate_limit_profile(SITE, body)
    await client.update_rate_limit_profile(SITE, "old-1", {"upKbps": 5})
    await client.delete_rate_limit_profile(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/old-1", {"upKbps": 5}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]
