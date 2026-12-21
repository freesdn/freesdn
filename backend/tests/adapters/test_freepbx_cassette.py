# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreePBX reads, replayed from recordings of the REAL lab PBX (FreePBX 17.0.33, Asterisk 22).

The PBX itself as a discovered device; the system info (GraphQL ``fetchAsteriskDetails``)
and the installed modules (GraphQL ``fetchInstalledModules``); and the reads FreePBX 17's
GraphQL has no query for, taken from the admin pages behind the web login saved next to
the API application: the SIP settings, the parking settings and the feature codes.
Active calls are read over AMI: ``test_freepbx_ami_cassette.py`` (``ami_reads``).

Only the API application's REST client connects: AMI and ARI are other ports and
accounts, and a login there with the API application's id is a failed login (the lab
PBX's fail2ban bans the host after a few).

Record against the lab PBX only (VM 1056, 10.250.0.16): FREESDN_RECORD_FIXTURES=1,
FREESDN_CASSETTE_DIR (off-repo), FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME / _PASSWORD
(the API application's client id and secret) and FREESDN_RECORD_WEB_USERNAME / _PASSWORD
(the web admin login). Both logins are scrubbed from what is saved. Absent cassettes skip
(public CI).
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from typing import Any

from app.adapters.base import AdapterResult
from app.adapters.freepbx import FreePBXAdapter
from tests.fixtures_harness import recording_enabled, use_cassette


def _adapter() -> FreePBXAdapter:
    if not recording_enabled():
        return FreePBXAdapter(
            host="freepbx.invalid",
            username="replay",
            password="replay",
            web_port=443,
            use_ssl=True,
            verify_ssl=False,
            api_client_id="replay",
            api_client_secret="replay",
        )
    return FreePBXAdapter(
        host=os.environ["FREESDN_RECORD_HOST"],
        username=os.environ.get("FREESDN_RECORD_WEB_USERNAME", ""),
        password=os.environ.get("FREESDN_RECORD_WEB_PASSWORD", ""),
        web_port=int(os.environ.get("FREESDN_RECORD_PORT", "443")),
        use_ssl=os.environ.get("FREESDN_RECORD_USE_SSL", "true") != "false",
        verify_ssl=False,
        api_client_id=os.environ.get("FREESDN_RECORD_USERNAME"),
        api_client_secret=os.environ.get("FREESDN_RECORD_PASSWORD"),
    )


async def _read(name: str, read: Callable[[FreePBXAdapter], Awaitable[Any]]) -> Any:
    # The token request's client id is recorded as the lab's (scrubbed); a replay sends
    # "replay". The web login's username is never compared, its password is redacted.
    with use_cassette(f"freepbx/{name}", verify_ssl=False, ignore_body_keys=("client_id",)):
        pbx = _adapter()
        await pbx._rest.connect()
        try:
            return await read(pbx)
        finally:
            await pbx._rest.disconnect()


def _ok(result: AdapterResult) -> Any:
    assert isinstance(result, AdapterResult)
    assert result.success, result.error
    return result.data


async def test_discover_devices_reports_the_pbx() -> None:
    devices = await _read("discover_devices", lambda pbx: pbx.discover_devices())
    # Without AMI the PBX alone is discovered; the API answering makes it online.
    assert [(d.device_type, d.status) for d in devices] == [("pbx", "online")]


async def test_system_info_carries_the_asterisk_details() -> None:
    info = _ok(await _read("get_system_info", lambda pbx: pbx.get_system_info()))
    assert info["rest_available"] is True
    assert info["ami_connected"] is False
    assert isinstance(info["freepbx_status"], dict)
    # Without AMI the version comes from the Admin API (Asterisk 22 on the lab PBX).
    assert str(info["asterisk_version"]).startswith("22")


async def test_installed_modules_are_listed() -> None:
    modules = _ok(await _read("get_installed_modules", lambda pbx: pbx.get_installed_modules()))
    assert isinstance(modules, list)
    assert {"core", "framework", "sipsettings"} <= set(modules)


async def test_sip_settings_are_read_from_the_settings_page() -> None:
    settings = _ok(await _read("get_sip_settings", lambda pbx: pbx.get_sip_settings()))
    assert isinstance(settings, dict)
    assert len(settings) >= 10


async def test_parking_settings_are_read_from_the_settings_page() -> None:
    settings = _ok(await _read("get_parking_config", lambda pbx: pbx.get_parking_config()))
    assert isinstance(settings, dict)
    assert settings


async def test_feature_codes_are_read_from_the_admin_page() -> None:
    codes = _ok(await _read("get_feature_codes", lambda pbx: pbx.get_feature_codes()))
    assert isinstance(codes, list)
    assert len(codes) >= 10
    assert all(code.startswith("*") for code in codes)
