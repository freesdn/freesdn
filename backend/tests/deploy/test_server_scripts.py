# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The scripts an operator is told to run in the container are there, and safe to use.

The production image holds only the scripts its Dockerfile names. ``manage.py``, the way
back in for a locked administrator, was documented and printed its own command, and an
installation by install.sh answered "can't open file".
"""

from __future__ import annotations

import asyncio
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]
#: Only the backend's own folder is there in some test environments.
ROOT = BACKEND.parent

_CALL = r"python3?(?:\s+-[A-Za-z])*\s+(?:(?:/app/|\./)?scripts/(\w+)\.py|-m\s+scripts\.(\w+))"
_IN_THE_CONTAINER = re.compile(_CALL)
_THROUGH_COMPOSE = re.compile(r"docker compose\b[^\n]*?\s(?:exec|run)\s[^\n]*?" + _CALL)
_IMPORT = re.compile(r"^\s*(?:from|import)\s+scripts\.(\w+)()", re.MULTILINE)
_COPIED = re.compile(r"^COPY --chown=appuser:appgroup scripts/(\w+)\.py \./scripts/\1\.py$", re.M)


def _files(base: Path, *patterns: str) -> Iterator[Path]:
    for pattern in patterns:
        yield from (path for path in base.glob(pattern) if path.is_file())


def _named(pattern: re.Pattern[str], paths: Iterator[Path]) -> dict[str, str]:
    """The scripts these files name, each with one of the files."""
    found = {}
    for path in paths:
        text = re.sub(r"\\\r?\n\s*", " ", path.read_text(encoding="utf-8", errors="replace"))
        for match in pattern.finditer(text):
            found[match[1] or match[2]] = path.relative_to(ROOT).as_posix()
    return found


def test_every_script_an_operator_is_told_to_run_is_in_the_image() -> None:
    dockerfile = (BACKEND / "Dockerfile").read_text(encoding="utf-8").replace("\r\n", "\n")
    copied = set(_COPIED.findall(dockerfile.split(" AS production\n", 1)[1]))

    # What runs in the image, or prints an instruction there, names its own scripts.
    named = _named(
        _IN_THE_CONTAINER,
        _files(BACKEND, "*.sh", "app/**/*.py", "alembic/versions/*.py"),
    )
    named |= _named(_IN_THE_CONTAINER, _files(ROOT, "docker-compose*.yml"))
    named |= _named(_THROUGH_COMPOSE, _files(BACKEND, "scripts/*.py", "docs/**/*", "README*"))
    everywhere = ("*.md", "*.sh", ".env*.example", "docker/**/*", "scripts/*", "launch-kit/core/*")
    pages = ("website-docs/src/**/*.md*", "frontend/public/locales/**/*.json")
    named |= _named(_THROUGH_COMPOSE, _files(ROOT, *everywhere, *pages))
    named |= _named(_IMPORT, (BACKEND / "scripts" / f"{name}.py" for name in sorted(copied)))

    assert {"ip_blocks", "manage", "migrate", "migration_lock"} <= set(named), "the search broke"
    assert {name: where for name, where in named.items() if name not in copied} == {}


@pytest.mark.parametrize(
    "command",
    [
        ("reset-password", "--email", "nobody@example.invalid"),
        ("create-user", "--email", "n@example.invalid", "--username", "n", "--role", "none"),
    ],
)
@pytest.mark.parametrize("password", [(), ("--password", "Typed-In-Public-9!")])
async def test_a_password_on_the_command_line_is_called_a_risk(
    command: tuple[str, ...], password: tuple[str, ...]
) -> None:
    """It stays in the shell history, and everybody on the server sees it in the process
    list. Both commands stop before they change anything: no such account, no such role."""
    ran = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "scripts/manage.py", *command, *password],
        cwd=BACKEND,
        env=os.environ.copy(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert ran.returncode == 1, ran.stdout + ran.stderr
    assert "Error: " in ran.stdout
    assert ("shell history" in ran.stderr) is bool(password)
    assert "Typed-In-Public" not in ran.stdout + ran.stderr
