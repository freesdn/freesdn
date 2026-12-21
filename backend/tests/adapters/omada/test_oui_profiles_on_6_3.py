"""Omada 6.3's OUI profiles (lab 6.3.0.111, 2026-12-15).

6.3 makes one by ``POST setting/profiles/oui-profiles`` with ``name`` and ``ouiCombine``
(entries of ``oui``, ``description`` and ``ouiType``) and answers the new id as the whole
result. It reads them back paged, sets ``ouiType`` to the OUI's number of hex digits (6,
7 or 9) whatever was sent, answers -1001 for a colon form and "Success" to another key
(dropped) and to an empty list. It changes one only whole, by PUT at
``oui-profiles/{id}`` (a PATCH answers -1600, a partial PUT -1). FreeSDN wrote to
``profiles/groups/oui``, which 6.3 answers with -1."""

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

HOME = f"{SETTING}/profiles/oui-profiles"
OLDER = f"{SETTING}/profiles/groups/oui"


class FakeOuiController(FakeProfilesController):
    """A 6.3 controller's OUI profiles, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.profiles: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path == HOME:
            if "currentPage" not in params:
                return _err(-1001, "Invalid request parameters.")
            return _ok(_page([copy.deepcopy(p) for p in self.profiles.values()], params))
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
            self.profiles.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        pid = path.rsplit("/", 1)[1] if method == "PUT" else f"oui-{len(self.profiles) + 1}"
        if any(p["name"] == body["name"] and p["id"] != pid for p in self.profiles.values()):
            return _err(-33781, "This OUI profile already exists.")
        entries = []
        for entry in body.get("ouiCombine") or []:
            if ":" in entry["oui"]:
                return _err(-1001, "Invalid request parameters.")
            digits = len(entry["oui"].replace("-", ""))
            kept = {**entry, "ouiType": digits}
            if not self.keeps:
                kept["description"] = ""
            entries.append(kept)
        self.profiles[pid] = {
            "id": pid,
            "name": body["name"],
            "count": len(entries),
            "ouiCombine": entries,
            "resource": 0,
        }
        return _ok(pid if method == "POST" else None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeOuiController:
    ctrl = FakeOuiController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeOuiController:
    ctrl = FakeOuiController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _profile(*ouis: str, **extra: Any) -> dict[str, Any]:
    entries = [{"oui": oui, "description": "lab"} for oui in ouis or ("00-11-22",)]
    return {"name": "phones", "ouiCombine": entries, **extra}


async def test_an_oui_profile_is_made_changed_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_oui_profile(SITE, _profile("00-11-22", "70-B3-D5-1"))
    assert made == {"id": "oui-1"}
    assert fake.sent[-1] == (
        "POST",
        HOME,
        {
            "name": "phones",
            "ouiCombine": [
                {"oui": "00-11-22", "description": "lab", "ouiType": 6},
                {"oui": "70-B3-D5-1", "description": "lab", "ouiType": 7},
            ],
        },
    )

    await client.update_oui_profile(SITE, "oui-1", {"name": "desk phones"})
    assert fake.sent[-1][:2] == ("PUT", f"{HOME}/oui-1")
    assert fake.sent[-1][2]["name"] == "desk phones"
    assert [e["oui"] for e in fake.sent[-1][2]["ouiCombine"]] == ["00-11-22", "70-B3-D5-1"]

    await client.delete_oui_profile(SITE, "oui-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/oui-1")
    assert fake.profiles == {}


async def test_a_nine_digit_oui_gets_the_type_6_3_gives_it(fake):
    client = (await _adapter())._client

    await client.create_oui_profile(SITE, _profile("70-B3-D5-30-0"))

    assert fake.sent[-1][2]["ouiCombine"][0]["ouiType"] == 9


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({"name": "n", "ouiList": ["00:11:22"]}, "it named ouiList"),
        (_profile(description="x"), "it named description"),
        (_profile("00:11:22"), "dashed pairs"),
        (_profile("00-11-2"), "dashed pairs"),
        (_profile("00-11-22-33"), "dashed pairs"),
        ({"name": "n", "ouiCombine": [{"oui": "00-11-22", "ouiType": 7}]}, "ouiType 6, not 7"),
        ({"name": "n", "ouiCombine": [{"oui": "00-11-22", "note": "x"}]}, "takes only"),
        ({"name": "n", "ouiCombine": [{"oui": "00-11-22", "description": "x" * 129}]}, "128"),
        ({"name": "n", "ouiCombine": []}, "at least one OUI"),
        (_profile(name=""), "needs a name"),
    ],
)
async def test_a_profile_6_3_would_refuse_or_keep_otherwise_is_refused_first(fake, config, why):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_oui_profile(SITE, config)
    assert fake.sent == []


async def test_a_change_6_3_cannot_take_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_oui_profile(SITE, _profile())
    sent = len(fake.sent)

    for change, why in (
        ({}, "names what to change"),
        ({"ouiCombine": []}, "at least one OUI"),
        ({"ouiList": ["00-11-23"]}, "it named ouiList"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_oui_profile(SITE, "oui-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_oui_profile(SITE, "oui-9", {"name": "x"})
    assert len(fake.sent) == sent


async def test_an_entry_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: ouiCombine"):
        await client.create_oui_profile(SITE, _profile())


async def test_the_next_read_sees_the_new_profile(fake):
    client = (await _adapter())._client
    assert await client.list_oui_profiles(SITE) == []

    await client.create_oui_profile(SITE, _profile())

    assert [p["name"] for p in await client.list_oui_profiles(SITE)] == ["phones"]


async def test_a_firmware_without_the_6_3_home_gets_the_callers_body(older):
    client = (await _adapter())._client
    body = {"name": "n", "ouiList": ["00:11:22"]}

    await client.create_oui_profile(SITE, body)
    await client.update_oui_profile(SITE, "old-1", {"name": "m"})
    await client.delete_oui_profile(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/old-1", {"name": "m"}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]


async def test_a_profile_stored_with_no_oui_can_be_renamed(fake):
    """Row 123: 6.3 keeps an OUI profile with an empty list (made on the controller);
    its rename was refused for the list the caller never sent. A caller still cannot
    empty one."""
    client = (await _adapter())._client
    fake.profiles["oui-9"] = {
        "id": "oui-9",
        "name": "empty",
        "count": 0,
        "ouiCombine": [],
        "resource": 0,
    }

    await client.update_oui_profile(SITE, "oui-9", {"name": "renamed"})

    assert fake.sent[-1] == ("PUT", f"{HOME}/oui-9", {"name": "renamed", "ouiCombine": []})
    with pytest.raises(OmadaApiError, match="at least one OUI"):
        await client.update_oui_profile(SITE, "oui-9", {"ouiCombine": []})
