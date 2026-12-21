"""Omada 6.3's IP, MAC and domain group writes (lab 6.3.0.111, 2026-12-15).

6.3 makes a group by ``POST setting/profiles/groups`` with ``name``, ``type`` (0 IP, 2 MAC,
7 domain) and the type's list (``ipList`` of ``{ip, mask, description}``,
``macAddressList`` of ``{macAddress}``, ``domainNamePort`` of ``{address, port,
description}``) and answers the new ``groupId``. It changes one only whole, by PATCH at
``setting/profiles/groups/{type}/{id}`` (a partial body -1001, a PUT -1600), and deletes
it there. It answers "Success" to another key and drops it, drops a group's
``description`` and a MAC entry's ``description``, adds ``ruleId`` to a MAC entry, and
answers -1001 for an empty list and -33702 for a name the site has. FreeSDN wrote to
paths 6.3 does not serve (``profiles/groups/mac``, ``profiles/groups/domain``,
``firewall/ipGroups``) with field names no firmware takes."""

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

GROUPS = f"{SETTING}/profiles/groups"
FIELDS = {0: "ipList", 2: "macAddressList", 7: "domainNamePort"}
KINDS = {"ip_group": 0, "mac_group": 2, "domain_group": 7}
OLDER = {
    "ip_group": "/firewall/ipGroups",
    "mac_group": "/profiles/groups/mac",
    "domain_group": "/profiles/groups/domain",
}
ENTRIES = {
    "ip_group": [{"ip": "10.250.99.0", "mask": 24, "description": "lab"}],
    "mac_group": [{"macAddress": "02-AA-BB-CC-DD-02"}],
    "domain_group": [{"address": "*.example.org", "port": "443", "description": "d"}],
}


class FakeGroupController(FakeProfilesController):
    """A 6.3 controller's groups, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.groups: dict[str, dict[str, Any]] = {}
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True
        self.answers_id = True

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not self.older and path.startswith(GROUPS + "/"):
            kind = int(path.rsplit("/", 1)[1])
            rows = [copy.deepcopy(g) for g in self.groups.values() if g["type"] == kind]
            return _ok({"data": rows})
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        if self.older:
            if path.startswith(SETTING) and any(
                path[len(SETTING) :].startswith(o) for o in OLDER.values()
            ):
                return _ok(None)
            return _err(*UNSUPPORTED)
        if not path.startswith(GROUPS):
            return super().write(method, path, body)
        if method == "PUT":
            return _err(*UNSUPPORTED)
        if method == "DELETE":
            self.groups.pop(path.rsplit("/", 1)[1], None)
            return _ok(None)
        field = FIELDS[body["type"]]
        if not body.get("name") or body.get(field) is None:
            return _err(-1001, "must not be null\n")
        if not body[field]:
            return _err(-1001, "The ipList of group should not be empty.")
        gid = path.rsplit("/", 1)[1] if method == "PATCH" else f"g-{len(self.groups) + 1}"
        if any(g["name"] == body["name"] and g["groupId"] != gid for g in self.groups.values()):
            return _err(-33702, "This group name already exists.")
        entries = []
        for n, entry in enumerate(body[field]):
            kept = dict(entry)
            if body["type"] == 2:
                kept = {"ruleId": 1000 + n, "macAddress": entry["macAddress"].upper()}
            entries.append(kept)
        if not self.keeps:
            entries = entries[:-1] or [{"ip": "0.0.0.0", "mask": 0}]
        self.groups[gid] = {"groupId": gid, "name": body["name"], "type": body["type"]}
        self.groups[gid][field] = entries
        if method != "POST" or not self.answers_id:
            return _ok(None)
        # The lab's IP and domain group creates answered the new id; its MAC group
        # create, ``{"profileId": id}``.
        return _ok({"profileId": gid} if body["type"] == 2 else gid)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeGroupController:
    ctrl = FakeGroupController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeGroupController:
    ctrl = FakeGroupController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _group(kind: str, **extra: Any) -> dict[str, Any]:
    return {"name": f"lab {kind}", FIELDS[KINDS[kind]]: copy.deepcopy(ENTRIES[kind]), **extra}


@pytest.mark.parametrize("kind", list(KINDS))
async def test_a_group_is_made_changed_and_deleted_in_the_6_3_form(fake, kind):
    client = (await _adapter())._client
    field = FIELDS[KINDS[kind]]

    made = await getattr(client, f"create_{kind}")(SITE, _group(kind))
    assert made == {"id": "g-1", "groupId": "g-1"}
    assert fake.sent[-1] == (
        "POST",
        GROUPS,
        {"name": f"lab {kind}", "type": KINDS[kind], field: ENTRIES[kind]},
    )

    await getattr(client, f"update_{kind}")(SITE, "g-1", {"name": "renamed"})
    method, path, body = fake.sent[-1]
    assert (method, path) == ("PATCH", f"{GROUPS}/{KINDS[kind]}/g-1")
    assert body == {"name": "renamed", "type": KINDS[kind], field: ENTRIES[kind]}

    await getattr(client, f"delete_{kind}")(SITE, "g-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{GROUPS}/{KINDS[kind]}/g-1")
    assert fake.groups == {}


@pytest.mark.parametrize(
    ("kind", "config", "why"),
    [
        ("mac_group", {"name": "n", "macList": ["02-AA-BB-CC-DD-02"]}, "it named macList"),
        ("ip_group", _group("ip_group", description="note"), "it named description"),
        (
            "mac_group",
            {
                "name": "n",
                "macAddressList": [{"macAddress": "02-AA-BB-CC-DD-02", "description": "x"}],
            },
            "it named description",
        ),
        (
            "mac_group",
            {"name": "n", "macAddressList": [{"macAddress": "02:aa:bb:cc:dd:02"}]},
            "controller's form",
        ),
        ("ip_group", _group("ip_group", type=2), "type 0"),
        ("ip_group", {"name": "n", "ipList": []}, "at least one entry"),
        ("ip_group", {"name": "n", "ipList": [{"ip": "10.0.0.0"}]}, "needs mask"),
        ("domain_group", {"domainNamePort": ENTRIES["domain_group"]}, "needs a name"),
    ],
)
async def test_a_group_6_3_would_take_for_something_else_is_refused_first(fake, kind, config, why):
    """The lab answered "Success" to each key it drops, and kept the rest."""
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await getattr(client, f"create_{kind}")(SITE, config)
    assert fake.sent == []


async def test_a_change_keeps_what_it_does_not_name(fake):
    client = (await _adapter())._client
    await client.create_ip_group(SITE, _group("ip_group"))
    wider = [{"ip": "10.250.96.0", "mask": 23, "description": ""}]

    await client.update_ip_group(SITE, "g-1", {"ipList": wider})

    assert fake.sent[-1][2] == {"name": "lab ip_group", "type": 0, "ipList": wider}
    assert fake.groups["g-1"]["ipList"] == wider


async def test_a_change_6_3_would_drop_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_ip_group(SITE, _group("ip_group"))
    sent = len(fake.sent)

    for change, why in (({"note": "x"}, "it named note"), ({}, "names name or ipList")):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_ip_group(SITE, "g-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_ip_group(SITE, "g-9", {"name": "x"})
    assert len(fake.sent) == sent


async def test_a_create_answered_with_no_id_finds_the_group_by_its_name(fake):
    client = (await _adapter())._client
    fake.answers_id = False

    made = await client.create_domain_group(SITE, _group("domain_group"))

    assert made == {"id": "g-1", "groupId": "g-1"}


async def test_an_entry_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: ipList"):
        await client.create_ip_group(SITE, _group("ip_group"))


async def test_the_next_read_sees_the_new_group_with_its_id(fake):
    client = (await _adapter())._client
    assert await client.list_mac_groups(SITE) == []

    await client.create_mac_group(SITE, _group("mac_group"))

    (row,) = await client.list_mac_groups(SITE)
    assert (row["id"], row["groupId"], row["name"]) == ("g-1", "g-1", "lab mac_group")


@pytest.mark.parametrize("kind", list(KINDS))
async def test_a_firmware_without_the_6_3_homes_gets_the_callers_body(older, kind):
    client = (await _adapter())._client
    body = {"name": "n", "anything": 1}
    base = f"{SETTING}{OLDER[kind]}"

    await getattr(client, f"create_{kind}")(SITE, body)
    await getattr(client, f"update_{kind}")(SITE, "old-1", {"name": "m"})
    await getattr(client, f"delete_{kind}")(SITE, "old-1")

    assert older.sent == [
        ("POST", base, body),
        ("PATCH", f"{base}/old-1", {"name": "m"}),
        ("DELETE", f"{base}/old-1", None),
    ]
