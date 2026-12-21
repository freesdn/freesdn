"""Omada 6.3's RADIUS profiles (lab 6.3.0.111, 2026-12-16).

6.3 makes one by ``POST setting/radiusProfiles`` with its web UI's form (``name``,
``authServer`` of {radiusServerIp, radiusPort, radiusPwd, radSecEnable, caCert,
clientCert}, ``radiusAccountingEnable`` and ``acctServer``, the switches) and answers
``{"id": ...}``; ``wirelessVlanAssignment`` and ``radiusAccountingEnable`` must not be
null. It reads the secrets back in clear and reads no certificate back. It changes one
only by its web UI's whole body, by PATCH at ``radiusProfiles/{id}`` with
``radiusProfileId`` and each server's ``caCert`` and ``clientCert`` (a partial body or a
key it only reads, such as ``builtInServer``, answers -1001; a PUT -1600), and deletes
it there (an unknown id answers success). A name the site has answers -34004, no server
-34011, accounting on with no server -1001; ``acctServer`` sent with accounting off is
dropped. FreeSDN wrote ``authServers`` of host, port and secret to ``profiles/radius``,
which 6.3 answers with -1600."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError, OmadaNotFoundError
from app.services.adapter_staging import outcome_is_unknown
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_profile_reads_on_6_3 import SETTING, FakeProfilesController
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

HOME = f"{SETTING}/radiusProfiles"
OLDER = f"{SETTING}/profiles/radius"
INVALID = (-1001, "Invalid request parameters.")
#: Keys 6.3 reads but refuses in an edit.
READ_ONLY = ("builtInServer", "serverEnable", "domainEnable", "coaEnable", "tunnelReplyEnable")
SWITCHES = (
    "wirelessVlanAssignment",
    "requireMessageAuthenticator",
    "proxy",
    "interimUpdateEnable",
    "interimUpdateInterval",
    "acctTimeout",
)
SERVER = {"radiusServerIp": "10.250.99.1", "radiusPort": 1812, "radiusPwd": "fake-auth-1"}
ACCT = {
    "accountingServerIp": "10.250.99.4",
    "accountingServerPort": 1813,
    "accountingServerPwd": "fake-acct-1",
}
SENT_FORM = {"radSecEnable": False, "caCert": "", "clientCert": ""}


class FakeRadiusController(FakeProfilesController):
    """A 6.3 controller's RADIUS profiles, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.profiles: dict[str, dict[str, Any]] = {}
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
        servers = [*body.get("authServer", []), *body.get("acctServer", [])]
        if method == "PATCH" and (
            "radiusProfileId" not in body
            or any(key in body for key in READ_ONLY)
            or any("caCert" not in s or "clientCert" not in s for s in servers)
        ):
            return _err(*INVALID)
        missing = [k for k in ("wirelessVlanAssignment", "radiusAccountingEnable") if k not in body]
        if missing:
            return _err(-1001, "".join(f"{k} should not be null\n" for k in missing))
        pid = path.rsplit("/", 1)[1] if method == "PATCH" else f"rp-{len(self.profiles) + 1}"
        if any(
            p["name"] == body["name"] and p["radiusProfileId"] != pid
            for p in self.profiles.values()
        ):
            return _err(-34004, "This RADIUS profile already exists.")
        if not body.get("authServer"):
            return _err(-34011, "Invalid IP address of the RADIUS server.")
        if body["radiusAccountingEnable"] and (
            not body.get("acctServer") or "interimUpdateEnable" not in body
        ):
            return _err(*INVALID)
        row: dict[str, Any] = {"radiusProfileId": pid, "name": body["name"]}
        for key in ("authServer", "acctServer"):
            if key in body and (key == "authServer" or body["radiusAccountingEnable"]):
                row[key] = [
                    {k: v for k, v in s.items() if k not in ("caCert", "clientCert")}
                    for s in body[key]
                ]
        row["radiusAccountingEnable"] = body["radiusAccountingEnable"]
        row |= {k: body[k] for k in SWITCHES if k in body}
        if body["radiusAccountingEnable"]:
            row.setdefault("acctTimeout", 3)
        row |= dict.fromkeys(READ_ONLY, False) | {"resource": 0}
        if not self.keeps:
            row["authServer"][0]["radiusPort"] = 1645
        self.profiles[pid] = row
        return _ok({"id": pid} if method == "POST" else None)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeRadiusController:
    ctrl = FakeRadiusController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeRadiusController:
    ctrl = FakeRadiusController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _profile(**extra: Any) -> dict[str, Any]:
    return {"name": "corp", "authServer": [dict(SERVER)], **extra}


def _with_accounting() -> dict[str, Any]:
    return _profile(radiusAccountingEnable=True, acctServer=[dict(ACCT)])


async def test_a_radius_profile_is_made_changed_and_deleted_in_the_6_3_form(fake):
    client = (await _adapter())._client

    made = await client.create_radius_profile(SITE, _profile())
    assert made == {"id": "rp-1"}
    assert fake.sent[-1] == (
        "POST",
        HOME,
        {
            "wirelessVlanAssignment": False,
            "radiusAccountingEnable": False,
            "interimUpdateEnable": False,
            "name": "corp",
            "authServer": [{**SERVER, **SENT_FORM}],
        },
    )

    await client.update_radius_profile(SITE, "rp-1", {"name": "corp-2"})
    method, path, body = fake.sent[-1]
    assert (method, path) == ("PATCH", f"{HOME}/rp-1")
    assert body["radiusProfileId"] == "rp-1"
    assert body["name"] == "corp-2"
    # The secret it did not name is sent as the controller holds it.
    assert body["authServer"] == [{**SERVER, **SENT_FORM}]
    assert not any(key in body for key in READ_ONLY)
    assert fake.profiles["rp-1"]["name"] == "corp-2"

    await client.delete_radius_profile(SITE, "rp-1")
    assert fake.sent[-1][:2] == ("DELETE", f"{HOME}/rp-1")
    assert fake.profiles == {}


async def test_accounting_is_made_with_its_servers(fake):
    client = (await _adapter())._client

    await client.create_radius_profile(SITE, _with_accounting())

    assert fake.sent[-1][2]["acctServer"] == [{**ACCT, **SENT_FORM}]
    assert fake.profiles["rp-1"]["acctServer"][0]["accountingServerPwd"] == "fake-acct-1"


async def test_accounting_turned_on_sends_interim_updates_a_row_does_not_hold(fake):
    """6.3 reads interimUpdateEnable back only when it was sent (a profile made in the
    controller or by an older FreeSDN may lack it) and refuses accounting without it
    (lab, 2026-12-16: -1001)."""
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _profile())
    del fake.profiles["rp-1"]["interimUpdateEnable"]

    await client.update_radius_profile(
        SITE, "rp-1", {"radiusAccountingEnable": True, "acctServer": [dict(ACCT)]}
    )

    assert fake.sent[-1][2]["interimUpdateEnable"] is False
    assert fake.profiles["rp-1"]["radiusAccountingEnable"] is True


async def test_turning_accounting_off_takes_its_servers_with_it(fake):
    """6.3 drops ``acctServer`` while accounting is off."""
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _with_accounting())

    await client.update_radius_profile(SITE, "rp-1", {"radiusAccountingEnable": False})

    assert "acctServer" not in fake.sent[-1][2]
    assert "acctServer" not in fake.profiles["rp-1"]


async def test_a_server_list_named_replaces_the_one_held(fake):
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _profile())
    second = {**SERVER, "radiusServerIp": "10.250.99.5", "radiusPwd": "fake-auth-2"}

    await client.update_radius_profile(SITE, "rp-1", {"authServer": [dict(SERVER), second]})

    assert [s["radiusServerIp"] for s in fake.profiles["rp-1"]["authServer"]] == [
        "10.250.99.1",
        "10.250.99.5",
    ]


@pytest.mark.parametrize(
    ("config", "why"),
    [
        (
            {"name": "corp", "authServers": [{"host": "10.0.0.1", "port": 1812, "secret": "s"}]},
            "it named authServers",
        ),
        (_profile(nasId="ap"), "it named nasId"),
        ({"name": "corp"}, "names its authServer list"),
        (_profile(authServer=[]), "list of one or more servers"),
        (_profile(authServer=[{**SERVER, "radiusServerIp": "radius.example.test"}]), "IPv4"),
        (_profile(authServer=[{**SERVER, "radiusServerIp": "fd00::1"}]), "IPv4"),
        (_profile(authServer=[{**SERVER, "radiusPort": 0}]), "1 to 65535"),
        (_profile(authServer=[{**SERVER, "radiusPort": 70000}]), "1 to 65535"),
        (_profile(authServer=[{**SERVER, "radiusPwd": ""}]), "visible ASCII"),
        (_profile(authServer=[{**SERVER, "radiusPwd": "two words"}]), "visible ASCII"),
        (_profile(authServer=[{**SERVER, "radiusPwd": "x" * 129}]), "visible ASCII"),
        (_profile(authServer=[{**SERVER, "radSecEnable": True}]), "radiusPwd only"),
        (_profile(name="x" * 65), "1 to 64 characters"),
        (_profile(proxy=1), "true or false"),
        (_profile(radiusAccountingEnable=True), "needs acctServer"),
        (_profile(acctServer=[dict(ACCT)]), "only while radiusAccountingEnable is true"),
        ({**_with_accounting(), "acctTimeout": 31}, "1 to 30 seconds"),
        ({**_with_accounting(), "interimUpdateInterval": 0}, "above 0"),
    ],
)
async def test_a_profile_6_3_would_refuse_or_drop_is_refused_first(fake, config, why):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.create_radius_profile(SITE, config)
    assert fake.sent == []


async def test_a_refused_secret_is_not_repeated_in_the_refusal(fake):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="Nothing was sent") as caught:
        await client.create_radius_profile(
            SITE, _profile(authServer=[{**SERVER, "radiusPwd": "not secret enough"}])
        )
    assert "not secret enough" not in str(caught.value)
    assert fake.sent == []


async def test_a_change_6_3_cannot_take_is_refused_first(fake):
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _profile())
    sent = len(fake.sent)

    for change, why in (
        ({}, "names what to change"),
        ({"radiusAccountingEnable": True}, "needs acctServer"),
        ({"acctServer": [dict(ACCT)]}, "only while radiusAccountingEnable is true"),
        ({"coaEnable": True}, "it named coaEnable"),
    ):
        with pytest.raises(OmadaApiError, match=why):
            await client.update_radius_profile(SITE, "rp-1", change)
    with pytest.raises(OmadaNotFoundError):
        await client.update_radius_profile(SITE, "rp-9", {"name": "x"})
    assert len(fake.sent) == sent


@pytest.mark.parametrize("held", ["coaEnable", "builtInServer", "tunnelReplyEnable", "RadSec"])
async def test_a_profile_set_in_the_controller_beyond_its_form_is_not_edited(fake, held):
    """6.3 reads back neither the CoA secret nor RadSec's certificates: an edit would
    send the profile without them."""
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _profile())
    if held == "RadSec":
        fake.profiles["rp-1"]["authServer"][0]["radSecEnable"] = True
    else:
        fake.profiles["rp-1"][held] = True
    sent = len(fake.sent)

    with pytest.raises(OmadaApiError, match=f"has {held} on"):
        await client.update_radius_profile(SITE, "rp-1", {"name": "corp-2"})
    assert len(fake.sent) == sent


async def test_a_profile_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: authServer"):
        await client.create_radius_profile(SITE, _profile())


async def test_a_name_the_site_has_is_the_controllers_refusal(fake):
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _profile())

    with pytest.raises(OmadaApiError) as caught:
        await client.create_radius_profile(SITE, _profile())
    assert caught.value.omada_error_code == -34004


async def test_the_next_read_sees_the_new_profile(fake):
    client = (await _adapter())._client
    assert await client.list_radius_profiles(SITE) == []

    await client.create_radius_profile(SITE, _profile())

    assert [p["name"] for p in await client.list_radius_profiles(SITE)] == ["corp"]


async def test_a_firmware_without_the_6_3_home_gets_the_callers_body(older):
    client = (await _adapter())._client
    body = {"name": "n", "authServers": [{"host": "10.0.0.1", "port": 1812, "secret": "s"}]}

    await client.create_radius_profile(SITE, body)
    await client.update_radius_profile(SITE, "old-1", {"name": "m"})
    await client.delete_radius_profile(SITE, "old-1")

    assert older.sent == [
        ("POST", OLDER, body),
        ("PATCH", f"{OLDER}/old-1", {"name": "m"}),
        ("DELETE", f"{OLDER}/old-1", None),
    ]


async def test_a_profile_id_the_controller_does_not_hold_is_not_deleted(fake):
    """6.3 answers success for a delete of an id it does not hold."""
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _profile())
    sent = len(fake.sent)

    with pytest.raises(OmadaNotFoundError):
        await client.delete_radius_profile(SITE, "rp-9")

    assert len(fake.sent) == sent
    assert list(fake.profiles) == ["rp-1"]


async def test_a_delete_the_controller_did_not_make_is_a_failure(fake, monkeypatch):
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _profile())
    write = fake.write

    def keeps(method: str, path: str, body: Any) -> httpx.Response:
        if method == "DELETE":
            fake.sent.append((method, path, body))
            return _ok(None)
        return write(method, path, body)

    monkeypatch.setattr(fake, "write", keeps)

    with pytest.raises(OmadaApiError, match="still holds it") as raised:
        await client.delete_radius_profile(SITE, "rp-1")
    assert not outcome_is_unknown(raised.value)  # still listed: not made


async def test_a_list_read_again_without_its_rows_does_not_clear_a_delete(fake, monkeypatch):
    """6.3 answering the list with no rows at all after a delete says nothing of it."""
    client = (await _adapter())._client
    await client.create_radius_profile(SITE, _profile())
    route = fake.route
    deleted: list[bool] = []
    write = fake.write

    def deletes(method: str, path: str, body: Any) -> httpx.Response:
        if method == "DELETE":
            deleted.append(True)
        return write(method, path, body)

    def empty(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == HOME and deleted:
            return _ok(None)
        return route(path, params)

    monkeypatch.setattr(fake, "write", deletes)
    monkeypatch.setattr(fake, "route", empty)

    with pytest.raises(OmadaApiError, match="without its rows"):
        await client.delete_radius_profile(SITE, "rp-1")
