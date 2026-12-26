# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The README grades each vendor as the application does (``app/adapters/maturity.py``).

It said "Not validated against real pfSense hardware" long after every read and write was
recorded on one, and "Production" with LAGs and PoE for Omada, where FreeSDN makes no LAG
and never switched a real port.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.adapters.base import AdapterMaturity, WriteMaturity
from app.adapters.maturity import ADAPTER_MATURITY, HIDDEN_ADAPTERS

README = Path(__file__).resolve().parents[3] / "README.md"
NAMES = {
    "Omada (TP-Link)": "omada",
    "OPNsense": "opnsense",
    "pfSense": "pfsense",
    "MikroTik / RouterOS": "mikrotik",
    "Proxmox VE": "proxmox",
    "Hikvision": "hikvision",
    "FreePBX / Asterisk": "freepbx",
    "Grandstream": "grandstream",
    "UniFi (Ubiquiti)": "unifi",
    "TrueNAS (iXsystems)": "truenas",
    "OpenWrt": "openwrt",
    "ONVIF generic": "onvif",
}
READS = {AdapterMaturity.VERIFIED: "Verified", AdapterMaturity.EXPERIMENTAL: "Experimental"}
CHANGES = {WriteMaturity.LIVE_VALIDATED: "Proven", WriteMaturity.PARTIAL: "Partly proven"}


def test_the_readme_grades_every_vendor_as_the_application_does() -> None:
    if not README.is_file():
        pytest.skip("the README is not part of this tree")
    text = README.read_text(encoding="utf-8")
    section = text.split("## Vendor support", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\| ([^|]+) \| \*\*([^*]+)\*\* \| \*\*([^*]+)\*\* \|", section, re.M)
    said = {name: (reads, changes) for name, reads, changes in rows if name != "Door controllers"}

    assert set(NAMES.values()) == set(ADAPTER_MATURITY) - HIDDEN_ADAPTERS
    assert said == {
        name: (READS[info.maturity], CHANGES[info.write_maturity])
        for name, info in ((name, ADAPTER_MATURITY[adapter]) for name, adapter in NAMES.items())
    }
