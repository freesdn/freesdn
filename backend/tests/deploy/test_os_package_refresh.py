# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every shipped OS-upgrade step re-runs when FreeSDN's version changes.

A plain ``docker compose build`` reuses an image's cached ``apk upgrade`` or
``apt-get upgrade`` layer for as long as the lines above it do not change, so
Debian and Alpine fixes published after an install's first build never reached
it on upgrade (26.12.0 had to tell users to rebuild postgres and logdb with
``--no-cache``). install.sh now passes ``FREESDN_OS_REFRESH=<version>`` with
``--pull``; an upgrade step re-runs only if its stage declares that ARG before
it. Builder stages are exempt: their packages do not ship.
"""

import re
from pathlib import Path

import pytest

from app import __version__

APP = Path(__file__).resolve().parents[3]
DOCKERFILES = sorted(
    [*APP.glob("docker/Dockerfile.*"), APP / "backend/Dockerfile", APP / "frontend/Dockerfile"]
)
UPGRADE = re.compile(r"\b(apk upgrade|apk -U upgrade|apt-get upgrade|apt-get -y upgrade)\b")
FROM = re.compile(r"^FROM\s+\S+(?:\s+AS\s+(\S+))?", re.IGNORECASE)


def _instructions(text: str) -> list[str]:
    """Dockerfile instructions with continuation lines joined, comments dropped."""
    out: list[str] = []
    current = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not current and (not stripped or stripped.startswith("#")):
            continue
        if stripped.startswith("#"):
            continue
        piece = stripped[:-1].rstrip() if stripped.endswith("\\") else stripped
        current = f"{current} {piece}" if current else piece
        if not stripped.endswith("\\"):
            out.append(current.strip())
            current = ""
    if current:
        out.append(current.strip())
    return out


def _unrefreshed_upgrades(text: str) -> list[str]:
    missing = []
    stage, declared = "", False
    for instruction in _instructions(text):
        match = FROM.match(instruction)
        if match:
            stage, declared = (match.group(1) or "final").lower(), False
        elif re.match(r"^ARG\s+FREESDN_OS_REFRESH\b", instruction):
            declared = True
        elif (
            instruction.upper().startswith("RUN ")
            and UPGRADE.search(instruction)
            and "builder" not in stage
            and not declared
        ):
            missing.append(f"stage {stage}: {instruction[:70]}")
    return missing


@pytest.mark.skipif(not DOCKERFILES, reason="Dockerfiles not present")
def test_every_shipped_os_upgrade_reruns_per_release():
    checked = 0
    failures = []
    for path in DOCKERFILES:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        checked += len(UPGRADE.findall(text))
        failures += [f"{path.relative_to(APP)}: {m}" for m in _unrefreshed_upgrades(text)]
    assert checked >= 13, "the shipped images lost their OS upgrade steps"
    assert not failures, "declare ARG FREESDN_OS_REFRESH before:\n" + "\n".join(failures)


def test_a_missing_declaration_is_caught():
    text = "FROM alpine:3.24 AS runtime\nRUN apk upgrade --no-cache \\\n && apk add curl\n"
    assert _unrefreshed_upgrades(text) == [
        "stage runtime: RUN apk upgrade --no-cache && apk add curl"
    ]
    later = "FROM alpine:3.24\nRUN apk upgrade --no-cache\nARG FREESDN_OS_REFRESH\n"
    assert _unrefreshed_upgrades(later), "an ARG after the upgrade does not refresh it"
    scoped = "FROM alpine AS a\nARG FREESDN_OS_REFRESH\nFROM alpine AS b\nRUN apk upgrade\n"
    assert _unrefreshed_upgrades(scoped), "an ARG does not cross into the next stage"
    builder = "FROM alpine AS ffmpeg-builder\nRUN apk upgrade --no-cache\n"
    assert _unrefreshed_upgrades(builder) == []


@pytest.mark.skipif(
    not (APP / "install.sh").is_file(), reason="installer not present in this layout"
)
def test_installer_keys_the_refresh_to_the_released_version():
    installer = (APP / "install.sh").read_text(encoding="utf-8")
    assert re.search(
        r'docker compose "\$\{COMPOSE_ARGS\[@\]\}" build --pull --build-arg "FREESDN_OS_REFRESH=',
        installer,
    )
    # install.sh reads the first `version = "..."` line of backend/pyproject.toml.
    pyproject = (APP / "backend/pyproject.toml").read_text(encoding="utf-8")
    first = re.search(r'^version = "([^"]*)"', pyproject, re.MULTILINE)
    assert first is not None and first.group(1) == __version__
