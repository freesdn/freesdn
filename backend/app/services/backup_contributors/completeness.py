# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Which contributors a complete archive of a shipped instance holds.

An archive is complete only when every expected contributor collected. One that is
missing from the registry when a backup runs (its module did not import or load, its
hook raised, a Celery worker child started without the modules) makes the archive
partial, so retention never lets it take the place of a complete one.

The check is on in every process, so a backup taken where the modules never loaded
(a worker child, an app run without its startup, a standalone caller) is judged too.
The test suite switches it off per test (tests/conftest.py): a unit test that registers
its own contributors is not judged against the real modules.
"""

from __future__ import annotations

from collections.abc import Iterable

# "core" is registered by BackupService; the others by the modules that own them:
# cameras, firewall, voip, and the network module's "vpn".
EXPECTED_CONTRIBUTORS = frozenset({"core", "cameras", "firewall", "voip", "vpn"})

_required = True


def absent_contributors(present: Iterable[str]) -> list[str]:
    """The expected contributors not in ``present``; none while the check is off."""
    if not _required:
        return []
    return sorted(EXPECTED_CONTRIBUTORS.difference(present))
