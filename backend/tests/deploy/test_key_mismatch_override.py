# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The override the log names when SECRET_KEY opens nothing reaches the server (E295).

The start refuses a key that opens none of the stored credentials and says to set
ALLOW_CREDENTIAL_KEY_MISMATCH. No compose file passed it on and none uses ``env_file``, so
setting it did nothing and the server could not be started at all.
"""

from __future__ import annotations

import pathlib

import pytest

yaml = pytest.importorskip("yaml")

NAME = "ALLOW_CREDENTIAL_KEY_MISMATCH"


def _repo_root() -> pathlib.Path | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / "docker-compose.yml").is_file() and (parent / "docker").is_dir():
            return parent
    return None


ROOT = _repo_root()
pytestmark = pytest.mark.skipif(ROOT is None, reason="compose files not in this checkout")


def test_the_api_gets_it_from_the_env_file_and_it_is_off_by_default() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["services"]["api"]["environment"][NAME] == f"${{{NAME}:-false}}"


@pytest.mark.parametrize("tier", ["", ".lite", ".pro", ".max"])
def test_the_example_settings_name_it_and_leave_it_off(tier: str) -> None:
    lines = (ROOT / f".env{tier}.example").read_text(encoding="utf-8").splitlines()
    assert f"# {NAME}=false" in lines
    assert not [line for line in lines if line.startswith(NAME)]
