# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Honesty guardrails for the SPLIT adapter maturity (reads graded separately
from writes).

A release-honesty audit found the single ``Verified`` badge oversold the WRITE
surface — reads are live-validated on the owner's fleet, but most writes are
gated + mock-tested and never proven on real hardware. These tests lock the
honest split so a write grade can't silently re-inflate to ``LIVE_VALIDATED``
(which must require PERSISTED real-device evidence, e.g. a cassette).
"""

from __future__ import annotations

from app.adapters.base import AdapterMaturity, WriteMaturity
from app.adapters.maturity import ADAPTER_MATURITY, MaturityInfo, get_maturity


def test_every_entry_carries_a_write_grade() -> None:
    """Each adapter is graded for writes (the field is mandatory on the model)."""
    for adapter_id, info in ADAPTER_MATURITY.items():
        assert isinstance(info.write_maturity, WriteMaturity), adapter_id


def test_write_default_is_the_non_overselling_mock_tested() -> None:
    """The honest default — an unproven write surface is MOCK_TESTED, never
    silently LIVE_VALIDATED (mirrors EXPERIMENTAL being the read default)."""
    assert MaturityInfo(AdapterMaturity.VERIFIED).write_maturity == WriteMaturity.MOCK_TESTED
    # Unknown adapter ⇒ experimental read AND a non-overselling write default.
    fallback = get_maturity("totally-unknown-vendor")
    assert fallback.maturity == AdapterMaturity.EXPERIMENTAL
    assert fallback.write_maturity == WriteMaturity.MOCK_TESTED


def test_no_write_is_live_validated_without_deliberate_evidence() -> None:
    """HONESTY RATCHET: today NO adapter's writes are graded LIVE_VALIDATED — the
    honest baseline (even UniFi, with one persisted VLAN cassette, is only
    PARTIAL). Upgrading any adapter to LIVE_VALIDATED is a deliberate act that
    must come with persisted real-device proof (a cassette) AND an update here —
    this test is the friction that prevents a silent re-oversell."""
    live = [
        a for a, i in ADAPTER_MATURITY.items() if i.write_maturity == WriteMaturity.LIVE_VALIDATED
    ]
    # truenas, 2026-12-07: every offered write recorded on the lab TrueNAS 25.10.8
    # (tests/adapters/test_truenas_ws_write_cassette.py). freepbx, 2026-12-08: every
    # offered write recorded on the lab FreePBX 17.0.33 (test_freepbx_write_cassette.py,
    # test_freepbx_ami_cassette.py). pfsense, 2026-12-08: every offered write recorded on
    # the lab pfSense CE 2.8.1, the reboot and the halt included
    # (test_pfsense_write_cassette.py).
    assert live == ["truenas", "freepbx", "pfsense"], (
        f"{live} now claim LIVE_VALIDATED writes — confirm each is backed by a "
        f"PERSISTED real-device write cassette before allowing it, then update this test."
    )


def test_known_honest_write_grades_are_locked() -> None:
    """Lock the audited grades so a regression can't quietly change them."""
    expected = {
        # omada moved MOCK_TESTED -> PARTIAL on 2026-12-15: a VLAN network and a port
        # profile lifecycle recorded on the lab Omada 6.3 controller, then SSIDs, groups,
        # port forwarding and more; 1:1 NAT, switch ACLs, PoE, VPN and WAN not recorded.
        "omada": WriteMaturity.PARTIAL,
        # hikvision moved MOCK_TESTED -> PARTIAL on 2026-12-09: image, motion, privacy
        # mask, line crossing, intrusion, NTP and reboot writes recorded on the two lab
        # cameras; PTZ, recording schedules and the smart extras not proven.
        "hikvision": WriteMaturity.PARTIAL,
        # grandstream moved MOCK_TESTED -> PARTIAL on 2026-12-09: key, config, provision
        # and reboot writes recorded on the lab GXP2170, the SIP account push too
        # (write_sip_account); firmware and factory reset not recorded.
        "grandstream": WriteMaturity.PARTIAL,
        # mikrotik moved MOCK_TESTED -> PARTIAL on 2026-12-06: the site-to-site
        # WireGuard tunnel push, replace and remove recorded on the lab CHR 7.25.2
        # (and a live handshake with the lab OPNsense); its other writes are not
        # proven yet.
        "mikrotik": WriteMaturity.PARTIAL,
        # some live-proven (historically / one persisted cassette), rest mock:
        "unifi": WriteMaturity.PARTIAL,
        # freepbx: extension, ring group and inbound route lifecycles and Apply Config
        # recorded on the lab FreePBX 17.0.33 (2026-12-08, PARTIAL); LIVE_VALIDATED the
        # same day once AMI queue members, originate, hang up and transfer were recorded.
        "freepbx": WriteMaturity.LIVE_VALIDATED,
        # truenas moved MOCK_TESTED -> PARTIAL on 2026-10-09. Its entry had not
        # been edited since 2026-06-30 and still claimed "no real-device write
        # validated yet", two months after 26.08.4 validated the
        # backup-destination write path live on a real TrueNAS 26.0 appliance.
        # The grade was PARTIAL rather than LIVE_VALIDATED because no cassette
        # was persisted. LIVE_VALIDATED on 2026-12-07: every write FreeSDN offers
        # (pool, dataset, snapshot, scrub, blob upload, backup destination) is
        # recorded on the lab TrueNAS 25.10.8.
        "truenas": WriteMaturity.LIVE_VALIDATED,
        # proxmox was DISABLED until 2026-11-12, which the badge rendered as
        # "Writes are intentionally disabled" while the Proxmox pages staged and
        # applied VM power, snapshot and config writes. PARTIAL on 2026-12-08: the
        # VM lifecycles (config, snapshots, power, migrate, clone, backup, restore,
        # delete) are recorded on the lab Proxmox VE 9.3.1 cluster; containers,
        # firewall, HA and the rest are not.
        "proxmox": WriteMaturity.PARTIAL,
        # pfsense moved EXPERIMENTAL -> PARTIAL on 2026-12-04: alias, rule and
        # VLAN-with-interface write lifecycles recorded on the lab pfSense CE
        # 2.8.1 (pfrest 2.11.1); its other writes are not proven yet. LIVE_VALIDATED on
        # 2026-12-08 once every write it offers was recorded, the reboot and halt last.
        "pfsense": WriteMaturity.LIVE_VALIDATED,
        # opnsense moved MOCK_TESTED -> PARTIAL on 2026-12-05: VLAN, DNS host
        # override, static route, alias and rule lifecycles recorded on the lab
        # OPNsense 26.7 (rule loads behind FreeSDN's own lockout guard); about 70
        # other writes are not proven yet.
        "opnsense": WriteMaturity.PARTIAL,
        # openwrt moved EXPERIMENTAL -> PARTIAL on 2026-12-07: rule, port forward,
        # source NAT, DHCP host, DNS host and domain override and static route
        # lifecycles recorded on the lab OpenWrt 25.12; its other writes are not
        # proven yet.
        "openwrt": WriteMaturity.PARTIAL,
        # onvif moved EXPERIMENTAL -> PARTIAL on 2026-12-09: image level, motion sensitivity
        # and reboot lifecycles recorded on both lab Hikvision cameras through ONVIF
        # (test_onvif_lab_cassette.py); PTZ, presets and other vendors not proven.
        "onvif": WriteMaturity.PARTIAL,
    }
    for adapter_id, wm in expected.items():
        assert ADAPTER_MATURITY[adapter_id].write_maturity == wm, adapter_id


def test_verified_read_adapters_document_their_write_state() -> None:
    """A Verified-read adapter must carry a write_note (so the UI tooltip + docs
    explain the write reality) UNLESS its writes are experimental."""
    for adapter_id, info in ADAPTER_MATURITY.items():
        if info.maturity == AdapterMaturity.VERIFIED:
            assert info.write_note.strip(), f"{adapter_id} verified-read but no write_note"
