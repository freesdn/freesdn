"""Omada 6.3's site mesh setting (lab 6.3.0.111, 2026-12-16).

It is the ``mesh`` section of the site settings: ``meshEnable``, ``autoFailoverEnable``,
``defGatewayEnable`` and ``fullSector``. A PATCH of ``setting`` takes it only whole: one
switch alone answers -1001 "Mesh setting parameter [meshEnable] should not be null.", a
value that is not true or false -1001, and another key is answered "Success" and dropped.
``setting/wireless/mesh``, where FreeSDN read and wrote, answers -1600."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import (
    SETTING,
    UNSUPPORTED,
    FakeOlderController,
    FakeSettingsController,
    _install,
)

OLDER = f"/sites/{SITE}/setting/wireless/mesh"
KEYS = ("meshEnable", "autoFailoverEnable", "defGatewayEnable", "fullSector")
MESH = dict.fromkeys(KEYS, True)


class FakeMeshController(FakeSettingsController):
    """A 6.3 controller's site mesh setting, as the lab answered."""

    def __init__(self) -> None:
        super().__init__()
        self.site_setting["mesh"] = dict(MESH)
        self.setting_answer: httpx.Response | None = None
        self.moves: dict[str, bool] = {}  # switches 6.3 moves on its own with a write

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == SETTING and self.setting_answer is not None:
            return self.setting_answer
        if path == OLDER:
            return _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path == SETTING and isinstance(body, dict) and "mesh" in body:
            self.writes.append((method, path, body))
            for key in KEYS:
                if body["mesh"].get(key) is None:
                    return _err(-1001, f"Mesh setting parameter [{key}] should not be null.")
                if not isinstance(body["mesh"][key], bool):
                    return _err(-1001, "Invalid request parameters.")
            if self.keeps:
                self.site_setting["mesh"] = {key: body["mesh"][key] for key in KEYS}
            self.site_setting["mesh"].update(self.moves)
            return _ok(None)
        if path == OLDER:
            self.writes.append((method, path, body))
            return _err(*UNSUPPORTED)
        return super().write(method, path, body)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeMeshController:
    ctrl = FakeMeshController()
    _install(monkeypatch, ctrl)
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeOlderController:
    ctrl = FakeOlderController()
    ctrl.site_setting.pop("mesh", None)
    ctrl.older[OLDER] = {"enabled": False, "maxHops": 3}
    _install(monkeypatch, ctrl)
    return ctrl


async def test_the_mesh_setting_is_read_from_the_site_settings(fake):
    client = (await _adapter())._client

    assert await client.get_mesh_detail_config(SITE) == MESH


async def test_one_switch_is_sent_with_all_four(fake):
    client = (await _adapter())._client

    await client.update_mesh_detail_config(SITE, {"fullSector": False})

    assert fake.writes[-1] == ("PATCH", SETTING, {"mesh": MESH | {"fullSector": False}})
    assert await client.get_mesh_detail_config(SITE) == MESH | {"fullSector": False}


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({"enabled": False, "maxHops": 3}, "takes only meshEnable, .*; it named enabled"),
        ({}, "it named nothing"),
        ({"meshEnable": 1}, "true or false; meshEnable is not"),
        ({"fullSector": "off"}, "true or false; fullSector is not"),
    ],
)
async def test_a_change_6_3_would_drop_or_refuse_is_not_sent(fake, config, why):
    """6.3 answers "Success" to another key and drops it; ``1`` read back as ``true``
    would pass a check by ``==``."""
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.update_mesh_detail_config(SITE, config)
    assert fake.writes == []


async def test_a_mesh_change_the_controller_did_not_keep_is_a_failure(fake):
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: fullSector"):
        await client.update_mesh_detail_config(SITE, {"fullSector": False})


async def test_an_odd_mesh_section_fails_the_read_and_keeps_the_6_3_path(fake):
    client = (await _adapter())._client
    fake.site_setting["mesh"] = {"meshEnable": True}

    with pytest.raises(OmadaApiError, match="could not be read"):
        await client.update_mesh_detail_config(SITE, {"fullSector": False})
    fake.site_setting["mesh"] = dict(MESH)

    await client.update_mesh_detail_config(SITE, {"fullSector": False})
    assert fake.writes[-1] == ("PATCH", SETTING, {"mesh": MESH | {"fullSector": False}})


async def test_a_firmware_without_the_section_uses_setting_wireless_mesh(older):
    client = (await _adapter())._client

    assert await client.get_mesh_detail_config(SITE) == {"enabled": False, "maxHops": 3}
    await client.update_mesh_detail_config(SITE, {"enabled": True, "maxHops": 2})

    assert older.writes[-1] == ("PUT", OLDER, {"enabled": True, "maxHops": 2})


async def test_a_switch_the_change_did_not_name_must_not_move(fake):
    client = (await _adapter())._client
    fake.moves = {"meshEnable": False}

    with pytest.raises(OmadaApiError, match="did not keep: meshEnable"):
        await client.update_mesh_detail_config(SITE, {"fullSector": False})


async def test_a_site_without_the_section_does_not_move_later_writes(fake):
    """One site's settings without a mesh section say nothing of the controller's."""
    client = (await _adapter())._client
    fake.site_setting.pop("mesh")

    with pytest.raises(OmadaApiError):
        await client.update_mesh_detail_config(SITE, {"fullSector": False})
    assert fake.writes[-1][:2] == ("PUT", OLDER)
    fake.site_setting["mesh"] = dict(MESH)

    await client.update_mesh_detail_config(SITE, {"fullSector": False})
    assert fake.writes[-1] == ("PATCH", SETTING, {"mesh": MESH | {"fullSector": False}})


@pytest.mark.parametrize("answer", [httpx.Response(404), httpx.Response(400)])
async def test_a_failed_settings_read_fails_and_is_not_the_older_path(fake, answer):
    client = (await _adapter())._client
    fake.setting_answer = answer

    with pytest.raises(OmadaApiError):
        await client.update_mesh_detail_config(SITE, {"fullSector": False})
    assert fake.writes == []
    fake.setting_answer = None

    await client.update_mesh_detail_config(SITE, {"fullSector": False})
    assert fake.writes == [("PATCH", SETTING, {"mesh": MESH | {"fullSector": False}})]


async def test_the_older_mesh_is_read_again_after_a_write(older):
    client = (await _adapter())._client
    assert await client.get_mesh_detail_config(SITE) == {"enabled": False, "maxHops": 3}

    await client.update_mesh_detail_config(SITE, {"enabled": True, "maxHops": 2})

    assert await client.get_mesh_detail_config(SITE) == {"enabled": True, "maxHops": 2}
