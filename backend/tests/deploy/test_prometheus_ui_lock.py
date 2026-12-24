# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The lock of the Prometheus user interface agrees with itself.

pnpm refuses a lock whose direct dependencies name another version than its overrides, and
the image is built on the host at every install and upgrade: one line that was left at the
old version stopped both, while the audit of the same lock was green.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

UI = Path(__file__).resolve().parents[3] / "docker" / "prometheus-build" / "ui"


@pytest.fixture(scope="module")
def lock() -> dict:
    return yaml.safe_load((UI / "pnpm-lock.yaml").read_text(encoding="utf-8"))


def test_the_lock_was_made_with_the_overrides_of_the_workspace(lock: dict) -> None:
    workspace = yaml.safe_load((UI / "pnpm-workspace.yaml").read_text(encoding="utf-8"))
    assert lock["overrides"] == workspace["overrides"]


def test_a_direct_dependency_has_the_version_of_its_override(lock: dict) -> None:
    # "name@>=2 <3": the first number says for which major version the override is.
    pinned = {}
    for selector, version in lock["overrides"].items():
        name, _, wanted = selector.rpartition("@")
        pinned[name, wanted.lstrip(">=").split()[0].split(".")[0]] = str(version)
    checked = 0
    for importer, groups in lock["importers"].items():
        for group in groups.values():
            for name, entry in group.items():
                major = str(entry["version"]).split(".")[0]
                if (name, major) not in pinned:
                    continue
                checked += 1
                version = str(entry["version"]).split("(")[0]
                assert (entry["specifier"], version) == (pinned[name, major],) * 2, (
                    f"{importer}: {name}"
                )
                assert f"{name}@{version}" in lock["packages"]
    assert checked
