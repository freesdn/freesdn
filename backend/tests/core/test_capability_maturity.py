# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Regression: the capability-maturity record is the in-product half of the
FEATURE-READINESS honesty rule (B1).

The 🔴 "built but unverified end-to-end" capabilities must read EXPERIMENTAL, the
default for anything unlisted must be EXPERIMENTAL (never silently presented as
production-ready), the earned ones read STABLE, and the 🔴 *modules* must carry
``is_beta`` so the Modules settings page badges them.
"""

from __future__ import annotations

from app.core.capability_maturity import (
    CAPABILITY_MATURITY,
    CapabilityMaturity,
    get_capability_maturity,
)


def test_unknown_capability_defaults_to_experimental():
    # The safe, non-overselling default — a forgotten/new capability is never
    # silently STABLE.
    assert get_capability_maturity("a_brand_new_thing").maturity is CapabilityMaturity.EXPERIMENTAL


def test_danger_zone_capabilities_are_experimental():
    # Still 🔴 — built but UNVERIFIED end-to-end. Promote one here only on real
    # evidence (live E2E / staged proof), never to look more finished than it is.
    for cap in (
        "ztp",
        "automation",
        "access_control",
        "vpn",
    ):
        assert get_capability_maturity(cap).maturity is CapabilityMaturity.EXPERIMENTAL, cap


def test_freepbx_writes_are_beta_until_the_phone_and_freepbx_16_checks():
    # Project decision 2026-12-08: BETA now, not STABLE. STABLE waits for hang-up and
    # transfer on a real phone-to-phone call and the reads on a FreePBX 16; the note
    # names both gaps until then.
    info = get_capability_maturity("voip_freepbx_write")
    assert info.maturity is CapabilityMaturity.BETA
    assert "not yet covered: hang-up and transfer" in info.notes.lower()
    assert "freepbx 16" in info.notes.lower()


def test_storage_is_beta_with_its_gaps_named():
    # Project decision 2026-12-31: BETA, on the recordings of every read and every offered
    # write. The note keeps what is missing for more than that.
    from app.adapters.base import WriteMaturity
    from app.adapters.maturity import ADAPTER_MATURITY

    info = get_capability_maturity("storage")
    assert info.maturity is CapabilityMaturity.BETA
    assert ADAPTER_MATURITY["truenas"].write_maturity is WriteMaturity.LIVE_VALIDATED
    assert "not yet covered: pool and dataset changes on physical disks" in info.notes.lower()
    assert "stay withheld" in info.notes.lower()


def test_verified_capabilities_are_beta():
    # Promoted 🔴→🟡 on real evidence: collector (live syslog ingest E2E), sso
    # (live OIDC E2E vs a real IdP + tamper tests), wifi_radius (staged-only
    # dual-gate + secret-at-rest + exact Omada-call proof). Each carries an
    # honest note naming what is NOT yet covered.
    for cap in ("collector", "sso", "wifi_radius"):
        assert get_capability_maturity(cap).maturity is CapabilityMaturity.BETA, cap


def test_earned_capabilities_are_stable():
    assert get_capability_maturity("backup_restore").maturity is CapabilityMaturity.STABLE
    assert get_capability_maturity("adapter_maturity").maturity is CapabilityMaturity.STABLE


def test_every_record_has_a_human_title():
    for cap_id, info in CAPABILITY_MATURITY.items():
        assert info.title, cap_id


def test_nonstable_modules_carry_the_beta_flag():
    # `is_beta` is the binary "show a non-stable badge on the Modules page" flag,
    # orthogonal to the 3-level capability maturity: both a BETA module (collector)
    # and an EXPERIMENTAL one (access_control) legitimately carry it.
    from app.modules.access_control.module import AccessControlModule
    from app.modules.collector.module import CollectorModule

    assert CollectorModule.get_manifest().is_beta is True
    assert AccessControlModule.get_manifest().is_beta is True


def test_freepbx_write_note_agrees_with_the_adapter_record():
    """The two maturity records disagreed: this note said the FreePBX write
    transport was stubbed while the adapter record said it was implemented and
    proven live. Whatever the grade, the capability note must not contradict it."""
    from app.adapters.base import WriteMaturity
    from app.adapters.maturity import ADAPTER_MATURITY

    # LIVE_VALIDATED since 2026-12-08: every offered write recorded on the lab PBX.
    assert ADAPTER_MATURITY["freepbx"].write_maturity is WriteMaturity.LIVE_VALIDATED
    note = get_capability_maturity("voip_freepbx_write").notes.lower()
    assert "stubbed" not in note
    assert "not yet functional" not in note
    assert "mocks only" not in note and "without a recorded cassette" not in note
    assert "every write freesdn offers is recorded" in note
