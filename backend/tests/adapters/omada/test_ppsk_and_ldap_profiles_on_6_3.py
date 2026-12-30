# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Omada 6.3's PPSK and LDAP profiles can be changed (E1639, E1640; lab 6.3.0.111, 2026-12-29).

A PPSK profile is changed by POST and only whole. The list leaves its keys out, the profile
read by itself has them; PATCH and PUT are answered -1600. An LDAP profile names itself by
``ldapProfileId`` and carries no ``id``: every change of one failed as "not on the controller".
"""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_profile_reads_on_6_3 import SETTING, FakeProfilesController
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

PPSK, LDAP = f"{SETTING}/profiles/ppsk", f"{SETTING}/profiles/ldap"
KEYS = [
    {"name": "one", "psk": "fsdn-test-psk-1", "vlan": 7},
    {"name": "two", "psk": "fsdn-test-psk-2"},
]
PROFILE = {"id": "pp-1", "profileName": "guests", "ppsk": KEYS, "type": 0}
PROFILE |= {"rateLimit": {"rateLimitId": "rl-1"}, "expiration": {"type": 0}}
SERVER = {"name": "corp", "status": True, "bindType": 2, "server": "192.0.2.9", "dstPort": 389}
SERVER |= {"useSsl": False, "regularDn": "cn=x", "regularPassword": "fsdn-test-1", "cn": "cn"}


class FakeKeysController(FakeProfilesController):
    """The two kinds of profile as the lab's controller keeps and answers them."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.ppsk = copy.deepcopy(PROFILE)
        self.ldap = {"ldapProfileId": "ld-1", **SERVER, "resource": 0}
        self.sent: list[tuple[str, str, Any]] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == PPSK:
            row = copy.deepcopy(self.ppsk)
            return _ok([row if self.older else {k: v for k, v in row.items() if k != "ppsk"}])
        if path == f"{PPSK}/pp-1" and not self.older:
            return _ok(copy.deepcopy(self.ppsk))
        if path.startswith(f"{PPSK}/") and not self.older:
            return _err(-34301, "This PPSK profile does not exist.")
        if path == LDAP:
            return _ok([copy.deepcopy(self.ldap)])
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        if path == f"{PPSK}/pp-1" and method == ("PATCH" if self.older else "POST"):
            if not isinstance(body.get("ppsk"), list):
                return _err(-1001, "must not be null\n")
            self.ppsk = {**body, "id": "pp-1"}
            return _ok(None)
        if path == f"{LDAP}/ld-1" and method == "PATCH":
            self.ldap = {**body, "ldapProfileId": "ld-1"}
            return _ok(None)
        return _err(*UNSUPPORTED)


def _install_fake(monkeypatch: pytest.MonkeyPatch, *, older: bool = False) -> FakeKeysController:
    ctrl = FakeKeysController(older=older)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_a_new_name_keeps_the_keys_of_the_profile(monkeypatch) -> None:
    fake = _install_fake(monkeypatch)
    client = (await _adapter())._client

    await client.update_ppsk_profile(SITE, "pp-1", {"profileName": "visitors"})

    whole = {**PROFILE, "profileName": "visitors"}
    assert fake.sent == [("POST", f"{PPSK}/pp-1", whole)] and fake.ppsk == whole


async def test_new_keys_replace_the_old_ones_and_nothing_else(monkeypatch) -> None:
    fake = _install_fake(monkeypatch)
    client = (await _adapter())._client

    await client.update_ppsk_profile(SITE, "pp-1", {"ppsk": [KEYS[1]]})

    assert fake.ppsk == {**PROFILE, "ppsk": [KEYS[1]]}
    assert (await client.get_ppsk_profile(SITE, "pp-1"))["ppsk"] == [KEYS[1]]


async def test_a_profile_that_is_gone_is_not_written(monkeypatch) -> None:
    fake = _install_fake(monkeypatch)
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="does not exist"):
        await client.update_ppsk_profile(SITE, "pp-9", {"profileName": "visitors"})
    assert fake.sent == []


async def test_a_firmware_that_does_not_serve_one_profile_gets_the_older_form(monkeypatch) -> None:
    fake = _install_fake(monkeypatch, older=True)
    client = (await _adapter())._client

    await client.update_ppsk_profile(SITE, "pp-1", {"profileName": "visitors"})

    ((method, _path, body),) = fake.sent
    assert method == "PATCH" and body == {**PROFILE, "profileName": "visitors"}


async def test_an_ldap_profile_is_changed_by_the_id_its_list_shows(monkeypatch) -> None:
    fake = _install_fake(monkeypatch)
    client = (await _adapter())._client

    (row,) = await client.list_ldap_profiles(SITE)
    assert row["id"] == "ld-1"
    await client.update_ldap_profile(SITE, row["id"], {"name": "office"})

    ((method, path, body),) = fake.sent
    assert (method, path) == ("PATCH", f"{LDAP}/ld-1")
    assert body == {"ldapProfileId": "ld-1", **SERVER, "resource": 0, "name": "office"}
