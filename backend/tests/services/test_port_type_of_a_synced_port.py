# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The type of a port, from the words a controller has for it (E1524)."""

from __future__ import annotations

import pytest

from app.models.devices import PortType
from app.services.controller_sync import _map_port_type


@pytest.mark.parametrize(
    ("said", "kind"),
    [
        ("QSFP+", PortType.QSFP),  # "sfp+" is a part of it, and was looked for first
        ("qsfp28", PortType.QSFP),
        ("40G QSFP", PortType.QSFP),
        ("SFP+", PortType.SFP_PLUS),
        ("10G SFP", PortType.SFP_PLUS),
        ("10G", PortType.SFP_PLUS),
        ("10GBASE-SR", PortType.SFP_PLUS),
        # Copper: no SFP+ module goes in there.
        ("10G RJ45", PortType.ETHERNET),
        ("10GBASE-T", PortType.ETHERNET),
        ("RJ-45 10G", PortType.ETHERNET),
        ("10G copper", PortType.ETHERNET),
        # A port for a module, whatever is in it.
        ("SFP+ 10GBASE-T", PortType.SFP_PLUS),
        ("SFP", PortType.SFP),
        ("GE", PortType.ETHERNET),
        ("", PortType.ETHERNET),
    ],
)
@pytest.mark.parametrize("field", ["type", "port_type", "media"])
def test_a_port_is_what_the_controller_calls_it(field: str, said: str, kind: PortType) -> None:
    assert _map_port_type({field: said}) == kind
