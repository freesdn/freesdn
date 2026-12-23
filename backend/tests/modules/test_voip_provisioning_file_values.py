# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The values a config template puts in a Grandstream provisioning file are the phone's own.

* Line keys went to P3231 / P3241 / P3251 with BLF as 1, which set no key; the lab
  GXP2170's own key settings are in ``adapters/grandstream`` already (E190).
* ``"TLS"`` in capitals became UDP, as any unknown transport did (E205).
"""

from __future__ import annotations

import re
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.grandstream.models import LineKeyConfig, LineKeyMode
from app.adapters.grandstream.provisioner import GrandstreamProvisioner, line_key_p_values
from app.modules.voip.provisioning import ProvisioningService


def _file(*, sip: dict[str, Any] | None = None, keys: list[Any] | None = None) -> dict[str, str]:
    template = SimpleNamespace(
        id=uuid4(),
        sip_settings=sip or {},
        codec_settings={},
        feature_settings={},
        provisioning_settings={},
        line_key_settings=keys or [],
        raw_overrides={},
        network_settings={},
        display_settings={},
        security_settings={},
    )
    phone = SimpleNamespace(id=uuid4(), extension=None, sip_password_enc=None, settings={})
    service = ProvisioningService.__new__(ProvisioningService)
    return dict(
        re.findall(r"<(P\d+)>([^<]*)</\1>", service._generate_grandstream_xml(phone, template))
    )


@pytest.mark.parametrize("index", [1, 6, 7, 48])
def test_a_template_line_key_sets_the_phones_own_key(index: int) -> None:
    """E190: the same P-values and mode as the adapter writes for this key."""
    written = _file(keys=[{"index": index, "mode": "blf", "value": "7921", "label": "Lab"}])

    expected = GrandstreamProvisioner()._line_key_to_p_values(
        LineKeyConfig(key_index=index, mode=LineKeyMode.BLF, value="7921", label="Lab")
    )
    assert {p: written.get(p) for p in expected} == expected
    assert not {"P3231", "P3241", "P3251", f"P323{index}", f"P324{index}"} & set(written)


@pytest.mark.parametrize(
    ("mode", "code", "account"),
    [("speed_dial", "10", "0"), ("BLF", "11", "0"), ("line", "0", None), ("none", "-1", None)],
)
def test_each_mode_is_the_phones_code_for_it(mode: str, code: str, account: str | None) -> None:
    """E190: speed dial was written as 2 and BLF as 1. A line key keeps its own account."""
    mode_p, account_p, _, _ = line_key_p_values(2)
    written = _file(keys=[{"index": 2, "mode": mode}])
    assert written.get(mode_p) == code and written.get(account_p) == account


def test_a_line_key_can_name_its_account() -> None:
    """E190: accounts count from 0, as in the adapter's own line keys."""
    _, account_p, _, _ = line_key_p_values(3)
    assert _file(keys=[{"index": 3, "mode": "line", "account": 1}])[account_p] == "1"


@pytest.mark.parametrize(
    "key",
    [
        {"index": 0, "mode": "blf", "value": "7921"},
        {"index": 49, "mode": "blf", "value": "7921"},
        {"index": "x", "mode": "blf", "value": "7921"},
        {"index": 1, "mode": "teleport", "value": "7921"},
        {"mode": "blf", "value": "7921"},
        "blf",
    ],
)
def test_a_key_the_phone_does_not_have_is_left_out(key: Any, caplog: Any) -> None:
    """E190: an unknown mode became "0", which makes the key a line; and the other keys
    of the template are still written."""
    good = {"index": 5, "mode": "blf", "value": "7913"}
    mode_p, _, _, value_p = line_key_p_values(5)

    written = _file(keys=[key, good])

    assert "7921" not in written.values()
    assert (written[mode_p], written[value_p]) == ("11", "7913")
    assert "line key left out" in caplog.text


@pytest.mark.parametrize(
    ("transport", "code"),
    [("TLS", "2"), ("tls", "2"), (" Tcp ", "1"), ("UDP", "0"), ("sctp", None)],
)
def test_the_transport_is_read_in_any_case(transport: str, code: str | None, caplog: Any) -> None:
    """E205: ``"TLS"`` was written as UDP. An unknown one is left out and logged: the
    phone keeps its own instead of being moved to UDP."""
    assert _file(sip={"server": "pbx.lab", "transport": transport}).get("P130") == code
    assert ("unknown SIP transport" in caplog.text) is (code is None)
