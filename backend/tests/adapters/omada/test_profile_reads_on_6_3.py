"""Omada 6.3's profile and group lists (lab 6.3.0.111, 2026-12-15).

6.3 keeps the groups as one list by type at ``setting/profiles/groups/{type}`` (0 IP,
2 MAC, 7 domain), the OUI profiles paged at ``setting/profiles/oui-profiles``, the time
ranges at ``setting/profiles/timeranges``, the rate limits at
``setting/profiles/rateLimits`` and the RADIUS profiles at ``setting/radiusProfiles``.
Where FreeSDN read them (``setting/firewall/ipGroups``, ``profiles/groups/mac``,
``profiles/groups/domain``, ``profiles/groups/oui``, ``profiles/timeRange``,
``profiles/rateLimit``, ``profiles/radius``) 6.3 answers -1600 or -1 "General error",
and it serves no read of one profile by its id (-1600)."""

from __future__ import annotations

import copy
import fnmatch
from typing import Any

import httpx
import pytest

from app.adapters.omada.client import _PROFILE_HOMES
from app.adapters.omada.exceptions import OmadaNotFoundError
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

SETTING = f"/sites/{SITE}/setting"
GENERAL = (-1, "General error.")
IP_ROW = {"groupId": "g-ip", "name": "office", "type": 0, "count": 1}
IP_ROW |= {"ipList": [{"ip": "10.20.0.0", "mask": 24}]}
MAC_ROW = {"groupId": "g-mac", "name": "printers", "type": 2, "count": 0, "macAddressList": []}
DOMAIN_ROW = {"groupId": "g-dom", "name": "updates", "type": 7, "buildIn": True}
DOMAIN_ROW |= {"domainName": [], "domainNamePort": []}
RATE_ROW = {"id": "rl-1", "name": "Default", "isDefault": True}
RATE_ROW |= {"downLimitEnable": False, "upLimitEnable": False}
RADIUS_ROW = {"radiusProfileId": "rp-1", "name": "corp", "authServer": []}
TIME_ROW = {"id": "tr-1", "name": "nights"}
OUI_ROW = {"id": "oui-1", "name": "phones"}

#: 6.3's homes and what they answer.
HOMES: dict[str, Any] = {
    "/profiles/groups/0": {"data": [IP_ROW]},
    "/profiles/groups/2": {"data": [MAC_ROW]},
    "/profiles/groups/7": {"data": [DOMAIN_ROW]},
    "/profiles/timeranges": {"data": [TIME_ROW]},
    "/profiles/rateLimits": [RATE_ROW],
    "/radiusProfiles": [RADIUS_ROW],
}
OUI_HOME = "/profiles/oui-profiles"
#: Where FreeSDN read them, and what 6.3 answers there.
OLDER = {
    "/firewall/ipGroups": UNSUPPORTED,
    "/profiles/groups/mac": GENERAL,
    "/profiles/groups/domain": GENERAL,
    "/profiles/groups/oui": GENERAL,
    "/profiles/timeRange": UNSUPPORTED,
    "/profiles/rateLimit": UNSUPPORTED,
    "/profiles/radius": UNSUPPORTED,
}


class FakeProfilesController(FakeLanController):
    """A 6.3 controller's profile lists, as the lab answered; ``older`` is a firmware
    without the 6.3 homes that serves the paths FreeSDN read."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__()
        self.older = older
        self.reads: list[str] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not path.startswith(SETTING):
            return super().route(path, params)
        tail = path[len(SETTING) :]
        self.reads.append(tail)
        if self.older:
            for base in OLDER:
                if tail == base:
                    return _ok({"data": [{"id": "old-1", "name": "older"}]})
                if tail.startswith(base + "/"):
                    return _ok({"id": tail.rsplit("/", 1)[1], "name": "older"})
            return _err(*UNSUPPORTED)
        if tail in HOMES:
            return _ok(copy.deepcopy(HOMES[tail]))
        if tail == OUI_HOME:
            return _ok(_page([dict(OUI_ROW)], params))
        for base, answer in OLDER.items():
            if tail == base or tail.startswith(base + "/"):
                return _err(*answer)
        return _err(*UNSUPPORTED)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeProfilesController:
    ctrl = FakeProfilesController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeProfilesController:
    ctrl = FakeProfilesController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


LISTS = [
    ("get_ip_groups", IP_ROW),
    ("list_mac_groups", MAC_ROW),
    ("list_domain_groups", DOMAIN_ROW),
    ("list_oui_profiles", OUI_ROW),
    ("list_time_ranges", TIME_ROW),
    ("list_rate_limit_profiles", RATE_ROW),
    ("list_radius_profiles", RADIUS_ROW),
]


#: The key each 6.3 row names itself by, when it is not ``id``.
OWN_KEY = {"groupId", "radiusProfileId"}


def _with_id(row: dict[str, Any]) -> dict[str, Any]:
    own = [key for key in OWN_KEY if key in row]
    return {**row, "id": row[own[0]]} if own else row


@pytest.mark.parametrize(("lister", "row"), LISTS)
async def test_each_list_is_read_where_6_3_keeps_it(fake, lister, row):
    """A row that names itself by ``groupId`` or ``radiusProfileId`` also carries ``id``,
    the field the profiles page and every other vendor use."""
    client = (await _adapter())._client

    assert await getattr(client, lister)(SITE) == [_with_id(row)]


@pytest.mark.parametrize(
    ("getter", "profile_id", "row"),
    [
        ("get_mac_group", "g-mac", MAC_ROW),
        ("get_domain_group", "g-dom", DOMAIN_ROW),
        ("get_time_range", "tr-1", TIME_ROW),
        ("get_radius_profile", "rp-1", RADIUS_ROW),
    ],
)
async def test_one_profile_is_found_in_its_6_3_list(fake, getter, profile_id, row):
    client = (await _adapter())._client

    assert await getattr(client, getter)(SITE, profile_id) == _with_id(row)
    with pytest.raises(OmadaNotFoundError):
        await getattr(client, getter)(SITE, "nope")


@pytest.mark.parametrize(("lister", "_row"), LISTS)
async def test_a_firmware_without_the_6_3_homes_reads_the_older_paths(older, lister, _row):
    client = (await _adapter())._client

    assert await getattr(client, lister)(SITE) == [{"id": "old-1", "name": "older"}]


async def test_one_profile_on_an_older_firmware_is_read_by_its_id(older):
    client = (await _adapter())._client

    assert await client.get_mac_group(SITE, "old-7") == {"id": "old-7", "name": "older"}
    assert older.reads[-1] == "/profiles/groups/mac/old-7"


async def test_the_ip_groups_a_6_3_controller_has_reach_the_reader(fake):
    """6.3's group ``type`` is a number and its entries are ``{ip, mask}``."""
    adapter = await _adapter()

    groups = await adapter.get_ip_groups()

    assert [(g["id"], g["name"], g["ip_list"]) for g in groups] == [
        ("g-ip", "office", ["10.20.0.0/24"])
    ]


async def test_a_write_clears_every_profile_list_it_may_change(fake):
    """Each list's 6.3 home and older path is cleared by a write. The match is
    case-sensitive on Linux: the older firewall and routing lists and 6.3's RADIUS
    profiles stayed cached after a write."""
    client = (await _adapter())._client
    for kind, (home, _paged, _key, older) in _PROFILE_HOMES.items():
        for tail in (home, older):
            key = client._cache_key("GET", f"/sites/{SITE}/setting/{tail}", None, None)
            patterns = client._DEFAULT_INVALIDATE_PATTERNS
            assert any(fnmatch.fnmatchcase(key, p) for p in patterns), (kind, tail)
