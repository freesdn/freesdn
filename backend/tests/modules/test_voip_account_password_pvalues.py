# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The SIP password of every account a Grandstream phone has is hidden wherever stored phone
settings are shown or copied. Accounts 5 and 6 (P706, P806) were missing from the list, so
their passwords were shown with the phone and its template, stood in the shown configuration
and went into a normal backup."""

import pytest

from app.adapters.grandstream.adapter import _FORBIDDEN_P_VALUES
from app.adapters.grandstream.constants import MAX_SIP_ACCOUNT, sip_account_p_values
from app.modules.voip.backup import _redact
from app.modules.voip.discovery import _CREDENTIAL_PVALUES
from app.modules.voip.setting_secrets import (
    CREDENTIAL_PVALUES,
    is_secret_setting,
    redact_config_xml,
    redact_settings,
)

ACCOUNTS = range(1, MAX_SIP_ACCOUNT + 1)
VALUE = "Xq7-of-this-test"


def _password(account: int) -> str:
    return str(sip_account_p_values(account)["password"])


@pytest.mark.parametrize("account", ACCOUNTS)
@pytest.mark.parametrize("spelled", [str.upper, str.lower, lambda key: key[1:]])
def test_the_password_of_every_account_is_hidden_in_settings(account, spelled) -> None:
    key = spelled(_password(account))

    assert is_secret_setting(key)
    shown = redact_settings({"p_values": {key: VALUE, "P270": "Front desk"}})
    assert VALUE not in str(shown)
    assert shown["p_values"]["P270"] == "Front desk"


@pytest.mark.parametrize("account", ACCOUNTS)
def test_nor_is_it_in_a_shown_configuration_or_a_normal_backup(account) -> None:
    key = _password(account)
    xml = f'<gs_provision><config version="1"><{key}>{VALUE}</{key}></config></gs_provision>'

    assert VALUE not in redact_config_xml(xml)
    assert _redact({"raw_overrides": {key: VALUE}}, pvalues=True) == {"raw_overrides": {}}


def test_one_list_for_what_is_shown_and_what_a_connection_test_reads() -> None:
    """What the adapter never writes as a plain setting because it is a password is on it."""
    assert _CREDENTIAL_PVALUES is CREDENTIAL_PVALUES
    passwords = {_password(n) for n in ACCOUNTS} | {"P2", "P196", "P1359"}
    assert passwords <= _FORBIDDEN_P_VALUES
    assert {p[1:] for p in passwords} <= CREDENTIAL_PVALUES
