"""Omada 6.3's mail server settings (lab 6.3.0.111, 2026-12-15).

They are the ``mailServer`` section of the controller settings (``controller/setting``),
taken only whole by PATCH: a partial one answers -1001 "smtpEnable should not be null",
an unknown key is dropped silently, and a section sent without the password clears it.
The read gives the password back. ``setting/system/email``, where FreeSDN wrote, answers
-1600."""

from __future__ import annotations

import copy
import json
from typing import Any

import httpx
import pytest

from app.adapters.omada import client as client_mod
from app.adapters.omada.exceptions import OmadaApiError
from app.services.adapter_omada_system import _scrub
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import API, CID, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

CONTROLLER = "/controller/setting"
OLD_EMAIL = "/setting/system/email"
MAIL = {
    "smtpEnable": True,
    "smtpServer": "192.0.2.25",
    "sslEnable": False,
    "authEnable": True,
    "username": "noc",
    "password": "mail-secret",
}
KNOWN = {"smtpEnable", "smtpServer", "smtpPort", "sslEnable", "authEnable", "username"}
KNOWN |= {"password", "senderAddress"}


class FakeMailController(FakeLanController):
    """A 6.3 controller's settings object, as the lab answered."""

    #: The controller-wide paths this fake takes writes on (the base fake: a site's).
    controller_paths: tuple[str, ...] = (CONTROLLER, OLD_EMAIL)

    def __init__(self, *, older: bool = False) -> None:
        super().__init__()
        self.older = older
        self.mail: dict[str, Any] = dict(MAIL)
        self.older_mail: dict[str, Any] = {"server": "", "port": 25}
        self.keeps = True
        self.writes: list[tuple[str, str, Any]] = []

    def takes_write(self, path: str) -> bool:
        return path in self.controller_paths

    async def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix(API)
        if request.method == "GET" or not self.takes_write(path):
            return await super().handler(request)
        # The controller-wide paths, behind the same login check as a site's.
        self.requests.append(request)
        sid = request.headers.get("cookie", "").partition("TPOMADA_SESSIONID=")[2]
        sid = sid.split(";")[0]
        if sid not in self.sessions or self.sessions[sid] != request.headers.get("Csrf-Token"):
            return httpx.Response(302, headers={"location": f"/{CID}/login"})
        body = json.loads(request.content) if request.content else None
        return self.write(request.method, path, body)

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == CONTROLLER:
            if self.older:
                return _err(*UNSUPPORTED)
            return _ok({"general": {"name": "lab"}, "mailServer": dict(self.mail)})
        if path == OLD_EMAIL:
            return _ok(dict(self.older_mail)) if self.older else _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path == CONTROLLER and not self.older:
            self.writes.append((method, path, copy.deepcopy(body)))
            if method != "PATCH":
                return _err(*UNSUPPORTED)
            section = body.get("mailServer")
            if section is not None:
                if section.get("smtpEnable") is None:
                    return _err(-1001, "smtpEnable should not be null\n")
                if self.keeps:
                    # Whole: a key it lacks is gone (the password too); an unknown one
                    # is dropped.
                    self.mail = {k: v for k, v in section.items() if k in KNOWN}
            return _ok(None)
        if path == OLD_EMAIL:
            self.writes.append((method, path, body))
            if not self.older:
                return _err(*UNSUPPORTED)
            self.older_mail = dict(body)
            return _ok(None)
        return super().write(method, path, body)


@pytest.fixture(autouse=True)
def _forget_unsupported_endpoints():
    client_mod._UNSUPPORTED_ENDPOINTS.clear()
    yield
    client_mod._UNSUPPORTED_ENDPOINTS.clear()


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeMailController:
    ctrl = FakeMailController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeMailController:
    ctrl = FakeMailController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_a_mail_change_sends_the_whole_section_and_keeps_the_password(fake):
    client = (await _adapter())._client

    await client.update_controller_smtp_config({"smtpPort": 2525})

    method, path, body = fake.writes[-1]
    assert (method, path) == ("PATCH", CONTROLLER)
    assert body == {"mailServer": {**MAIL, "smtpPort": 2525}}
    assert fake.mail["password"] == "mail-secret"


async def test_a_key_6_3_does_not_have_is_refused_before_anything_is_sent(fake):
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="may set only .* it named fromAddress, server"):
        await client.update_controller_smtp_config({"server": "x", "fromAddress": "y"})
    assert fake.writes == []


async def test_a_mail_value_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: smtpServer"):
        await client.update_controller_smtp_config({"smtpServer": "192.0.2.26"})


async def test_the_next_read_sees_the_change(fake):
    client = (await _adapter())._client
    assert (await client.get_controller_smtp_config())["smtpServer"] == "192.0.2.25"

    await client.update_controller_smtp_config({"smtpServer": "192.0.2.26"})

    assert (await client.get_controller_smtp_config())["smtpServer"] == "192.0.2.26"


async def test_a_firmware_without_the_section_writes_setting_system_email(older):
    client = (await _adapter())._client

    await client.update_controller_smtp_config({"server": "192.0.2.25", "port": 587})

    assert older.writes[-1] == ("PUT", OLD_EMAIL, {"server": "192.0.2.25", "port": 587})
    assert older.older_mail == {"server": "192.0.2.25", "port": 587}


def test_the_page_never_shows_the_password_6_3_reads_back():
    assert _scrub(dict(MAIL))["password"] == "***redacted***"


async def test_the_redacted_password_a_form_sends_back_keeps_the_stored_one(fake):
    """FreeSDN's read shows ``***redacted***`` in place of the password; a form sending
    the read back with one value changed set that text as the password.
    """
    client = (await _adapter())._client
    shown = _scrub(await client.get_controller_smtp_config())

    await client.update_controller_smtp_config({**shown, "smtpPort": 587})

    assert fake.writes[-1][2]["mailServer"]["password"] == "mail-secret"
    assert fake.mail["password"] == "mail-secret" and fake.mail["smtpPort"] == 587


async def test_a_password_the_controller_did_not_keep_is_a_failure(fake):
    """6.3 reads the password back, so a password change it did not keep is compared,
    and the failure names the key, never the value."""
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: password") as exc:
        await client.update_controller_smtp_config({"password": "new-secret"})
    assert "new-secret" not in str(exc.value) and "mail-secret" not in str(exc.value)
