# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The phone connection test reads every SIP account where the provisioner writes it.

Accounts 2 to 4 were read at the wrong P-values: the name from P402 (account 2's
server), the server from P407 (its display name), the user id from P405 (its auth
id), the auth id and the display name from P404 (its user id); accounts 5 and 6 were
never read (SORT E98). The account map (constants.sip_account_p_values) was read from
the aliases of a GXP2170, firmware 1.0.11.106.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.adapters.grandstream.constants import MAX_SIP_ACCOUNT, sip_account_p_values
from app.modules.voip import discovery
from tests.modules.test_voip_connection_test_secrets import (
    PHONE_IP,
    _FakePhone,
    _Resp,
    _SessionCM,
)

FIELDS = {
    "enable": ("active", "1"),
    "account_name": ("name", "Line {n}"),
    "server": ("server", "pbx{n}.example.lan"),
    "user_id": ("user_id", "10{n}"),
    "auth_id": ("auth_id", "auth-{n}"),
    "display_name": ("display_name", "Desk {n}"),
}


def _secret(n: int) -> str:
    return f"sip-secret-of-account-{n}-5c1e"


class _AccountsPhone(_FakePhone):
    """Answers config_get with accounts 2 to 6 at a GXP2170's P-values."""

    def get(self, url: str, params: dict[str, str] | None = None, **kw: Any) -> _Resp:
        if not url.endswith("/cgi-bin/config_get"):
            return super().get(url, params=params, **kw)
        self.requested_pvalues = (params or {}).get("pvalues", "").split(",")
        configs = []
        for n in range(2, MAX_SIP_ACCOUNT + 1):
            p = sip_account_p_values(n)
            for key, (_field, value) in FIELDS.items():
                alias = f"account.{n}.{key}"
                configs.append({"pvalue": p[key][1:], "value": value.format(n=n), "alias": alias})
            # Real firmware answers with what it has, asked or not.
            configs.append({"pvalue": p["password"][1:], "value": _secret(n), "alias": ""})
        return _Resp(200, {"configs": configs})


@pytest.fixture
def phone(monkeypatch: pytest.MonkeyPatch) -> _AccountsPhone:
    fake = _AccountsPhone()
    monkeypatch.setattr(discovery, "build_aiohttp_session", lambda **_: _SessionCM(fake))
    return fake


async def test_every_account_after_the_first_is_read_where_it_is_written(phone) -> None:
    result = await discovery.test_phone_connection(ip=PHONE_IP, username="admin", password="pw")

    accounts = {a["account"]: a for a in result["sip_accounts"]}
    assert sorted(accounts) == [str(n) for n in range(2, MAX_SIP_ACCOUNT + 1)]
    for n in range(2, MAX_SIP_ACCOUNT + 1):
        expected = {field: value.format(n=n) for field, value in FIELDS.values()}
        assert accounts[str(n)] == {**expected, "account": str(n)}


async def test_no_account_password_is_asked_for_or_returned(phone) -> None:
    result = await discovery.test_phone_connection(ip=PHONE_IP, username="admin", password="pw")

    asked = {p.strip().upper().removeprefix("P") for p in phone.requested_pvalues}
    passwords = {sip_account_p_values(n)["password"][1:] for n in range(2, MAX_SIP_ACCOUNT + 1)}
    assert {"701", "801"} <= asked
    assert not asked & passwords
    assert passwords <= discovery._CREDENTIAL_PVALUES
    dumped = json.dumps(result, default=str)
    assert not any(_secret(n) in dumped for n in range(2, MAX_SIP_ACCOUNT + 1))
