# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The log database sends no usage reports (E60).

TimescaleDB runs a telemetry job that reports to its vendor once a day unless
``timescaledb.telemetry_level`` is ``off``. FreeSDN says it does not phone home, and a
lab install showed the job succeeding every day. The setting is made in three places,
so that no way of starting the log database leaves it on: the Compose command, the
mounted custom configuration, and the image's default configuration for new clusters."""

from __future__ import annotations

import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
SETTING = "timescaledb.telemetry_level"


def _compose(name: str) -> dict:
    return yaml.safe_load((ROOT / name).read_text(encoding="utf-8")) or {}


def test_compose_starts_the_log_database_with_telemetry_off() -> None:
    command = _compose("docker-compose.yml")["services"]["logdb"]["command"]
    pairs = [command[i + 1] for i, arg in enumerate(command[:-1]) if arg == "-c"]
    assert f"{SETTING}=off" in pairs
    assert "shared_preload_libraries=timescaledb" in pairs


def test_no_overlay_replaces_the_log_database_command() -> None:
    for path in sorted(ROOT.glob("docker-compose.*.yml")):
        logdb = (_compose(path.name).get("services") or {}).get("logdb") or {}
        command = logdb.get("command")
        if command is not None:
            assert f"{SETTING}=off" in " ".join(map(str, command)), path.name


def test_mounted_configuration_turns_telemetry_off() -> None:
    text = (ROOT / "docker/postgres/logdb-custom.conf").read_text(encoding="utf-8")
    active = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(SETTING)]
    assert active == [f"{SETTING} = off"]


def test_image_default_configuration_turns_telemetry_off() -> None:
    dockerfile = (ROOT / "docker/Dockerfile.logdb").read_text(encoding="utf-8")
    sample = re.search(r'printf "([^"]*shared_preload_libraries[^"]*)"', dockerfile)
    assert sample is not None
    lines = sample.group(1).split("\\n")
    assert f"{SETTING} = off" in lines
    # Set before the include, so the mounted file can still say the same, not after it.
    assert lines.index(f"{SETTING} = off") < next(
        i for i, ln in enumerate(lines) if ln.startswith("include_if_exists")
    )
