# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Grandstream phone's second line: accounts 2 to 6 have their own P-values.

Read from the aliases of the lab GXP2170 (firmware 1.0.11.106, 2026-12-09): account 1 is
the old scattered block (P271 enable, P47 server, P48 outbound proxy, P35 user, P36 auth
id, P34 password, P3 display name, P270 name, P90 auto-answer); account N from 2 is the
block at 100 * N + 200 (account.2.enable is P401, account.3.enable P501). The provisioner
wrote nothing for any account but the first, the push refused every account but the
first, and its comment said account 2 was "+100" (P147, P135). The owner's FreePBX
condition needs a second line on the same phone (2026-12-08 evening): the push now takes
an account from 2 to 6 with ``extension_id``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.grandstream.constants import sip_account_p_values
from app.adapters.grandstream.models import SIPAccountConfig
from app.adapters.grandstream.provisioner import GrandstreamProvisioner
from app.modules.voip.service import VoIPError


def test_account_1_is_the_old_block() -> None:
    assert sip_account_p_values(1) == {
        "enable": "P271",
        "server": "P47",
        "outbound_proxy": "P48",
        "user_id": "P35",
        "auth_id": "P36",
        "password": "P34",
        "display_name": "P3",
        "account_name": "P270",
        "auto_answer": "P90",
    }


def test_account_2_is_the_phone_s_own_4xx_block() -> None:
    assert sip_account_p_values(2) == {
        "enable": "P401",
        "server": "P402",
        "outbound_proxy": "P403",
        "user_id": "P404",
        "auth_id": "P405",
        "password": "P406",
        "display_name": "P407",
        "account_name": "P417",
        "auto_answer": "P425",
    }


@pytest.mark.parametrize(("account", "enable", "user"), [(3, "P501", "P504"), (6, "P801", "P804")])
def test_later_accounts_follow_the_block(account: int, enable: str, user: str) -> None:
    keys = sip_account_p_values(account)
    assert (keys["enable"], keys["user_id"]) == (enable, user)


@pytest.mark.parametrize("account", [0, 7])
def test_an_unmapped_account_is_refused(account: int) -> None:
    with pytest.raises(ValueError):
        sip_account_p_values(account)


def test_the_provisioner_writes_account_2() -> None:
    account = SIPAccountConfig(
        account_index=1,  # 0-based: account 2
        sip_server="10.250.0.16",
        sip_user_id="7921",
        auth_password="s",
        display_name="line 2",
    )
    p = GrandstreamProvisioner()._account_to_p_values(account)
    assert p["P401"] == "1" and p["P402"] == "10.250.0.16" and p["P404"] == "7921"
    assert p["P405"] == "7921" and p["P406"] == "s" and p["P407"] == "line 2"
    assert not {"P34", "P35", "P47", "P271"} & set(p), "account 2 must not touch account 1"


# The push.


class _PhoneClient:
    def __init__(self) -> None:
        self.read: list[str] = []
        self.written: dict[str, str] = {}

    async def __aenter__(self) -> _PhoneClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def get_config(self, keys: list[str]) -> dict[str, str]:
        self.read = list(keys)
        return {}

    async def set_config(self, values: dict[str, str]) -> bool:
        self.written = dict(values)
        return True


async def _push(
    monkeypatch: pytest.MonkeyPatch, *, ext_found: bool = True, **kwargs: Any
) -> tuple[dict[str, Any], _PhoneClient]:
    from app.modules.voip import service as voip_service

    phone = SimpleNamespace(
        id=uuid4(), ip_address="10.250.20.31", extension_id=uuid4(), pbx_id=uuid4(), site_id=None
    )
    ext = SimpleNamespace(extension_number="7921", display_name="fsdn line 7921")
    pbx = SimpleNamespace(
        id=phone.pbx_id,
        ip_address="10.250.0.16",
        sip_port=5060,
        pbx_type="freepbx",
        name="lab",
    )
    client = _PhoneClient()

    class _Result:
        def __init__(self, row: Any) -> None:
            self.row = row

        def scalar_one_or_none(self) -> Any:
            return self.row

    class _DB:
        def __init__(self) -> None:
            self.rows = [ext if ext_found else None, pbx]

        async def execute(self, *_a: Any, **_k: Any) -> _Result:
            return _Result(self.rows.pop(0))

        async def commit(self) -> None:
            return None

        async def refresh(self, *_a: Any) -> None:
            return None

    svc = voip_service.VoIPService.__new__(voip_service.VoIPService)
    svc.db = _DB()

    async def _phone(*_a: Any, **_k: Any) -> Any:
        return phone

    async def _client(*_a: Any) -> _PhoneClient:
        return client

    async def _secret(*_a: Any, **_k: Any) -> tuple[dict[str, str], dict[str, str]]:
        return {"7921": "sip-secret-2"}, {}

    async def _through_staging(*_a: Any, perform: Any, **_k: Any) -> dict[str, Any]:
        return await perform()

    async def _scope(*_a: Any) -> Any:
        return SimpleNamespace(organization_id=None, site_id=None)

    async def _audit(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr(voip_service, "_voip_live_writes_blocked", lambda: False)
    monkeypatch.setattr(svc, "get_phone_for_write", _phone, raising=False)
    monkeypatch.setattr(svc, "_grandstream_client_for_phone", _client, raising=False)
    monkeypatch.setattr(svc, "_with_adapter", _secret, raising=False)
    monkeypatch.setattr(svc, "_audit_device_mutation", _audit, raising=False)
    monkeypatch.setattr("app.services.device_writes.write_through_staging", _through_staging)
    monkeypatch.setattr("app.services.device_writes.device_scope", _scope)
    kwargs = {"extension_id": phone.extension_id, **kwargs}
    result = await svc.push_sip_config_to_phone(phone.id, **kwargs)
    return result, client


async def test_a_second_line_goes_into_account_2(monkeypatch: pytest.MonkeyPatch) -> None:
    result, client = await _push(monkeypatch, account_index=2, extension_id=uuid4())
    assert client.written == {
        "P402": "10.250.0.16",
        "P404": "7921",
        "P405": "7921",
        "P406": "sip-secret-2",
        "P407": "fsdn line 7921",
        "P401": "1",
    }
    assert client.read == ["403"], "account 2's own outbound proxy is the one checked"
    assert result["plan"]["P406"] == "********" and "sip-secret-2" not in str(result)


async def test_a_second_line_needs_its_extension(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(VoIPError, match="Name the extension for account 2"):
        await _push(monkeypatch, account_index=2, extension_id=None)


async def test_account_1_keeps_the_phone_s_own_extension(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(VoIPError, match="Account 1 carries the phone's own extension"):
        await _push(monkeypatch, account_index=1, extension_id=uuid4())


async def test_an_extension_on_another_pbx_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(VoIPError, match="not on this phone's PBX"):
        await _push(monkeypatch, account_index=2, extension_id=uuid4(), ext_found=False)


async def test_an_unmapped_account_is_refused_by_the_push(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(VoIPError, match="accounts 1 to 6"):
        await _push(monkeypatch, account_index=7, extension_id=uuid4())
