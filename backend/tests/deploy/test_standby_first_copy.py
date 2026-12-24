# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The HA standby's first copy of the primary, cut short and begun again.

docker/postgres/standby-entrypoint.sh runs here as it ships, with stand-ins for
PostgreSQL's programs.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ENTRYPOINT = Path(__file__).resolve().parents[3] / "docker/postgres/standby-entrypoint.sh"
pytestmark = pytest.mark.skipif(
    not ENTRYPOINT.is_file() or shutil.which("bash") is None, reason="needs docker/ and bash"
)

_PROGRAMS = {
    "pg_isready": "exit 0",
    "psql": "exit 0",
    "pg_controldata": "exit 0",
    "chown": "exit 0",
    "gosu": 'shift; exec "$@"',
    # As the real one: it refuses a folder that holds anything, and writes PG_VERSION
    # among the first files and the control file last. CUT stops it in between.
    "pg_basebackup": """
        [ -z "$(ls -A "$PGDATA")" ] || { echo "directory is not empty" >&2; exit 1; }
        echo copied >> "$PGDATA/../copies"
        echo 18 > "$PGDATA/PG_VERSION"
        [ -z "${CUT:-}" ] || kill -9 $PPID $$
        mkdir "$PGDATA/global"; echo control > "$PGDATA/global/pg_control"
        touch "$PGDATA/standby.signal"
    """,
    "docker-entrypoint.sh": """
        [ -s "$PGDATA/global/pg_control" ] || { echo "no control file" >&2; exit 2; }
        echo started
    """,
}


def _start(tmp_path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    programs = tmp_path / "bin"
    programs.mkdir(exist_ok=True)
    for name, body in _PROGRAMS.items():
        (programs / name).write_text(f"#!/usr/bin/env bash\n{body}\n", newline="\n")
        (programs / name).chmod(0o755)
    return subprocess.run(
        ["bash", str(ENTRYPOINT)],
        env={
            **os.environ,
            "PATH": f"{programs}{os.pathsep}{os.environ['PATH']}",
            "PGDATA": str(tmp_path / "18" / "docker"),
            "PRIMARY_HOST": "postgres",
            "PRIMARY_PORT": "5432",
            "REPL_USER": "repl",
            "REPL_PASSWORD": "x",
            "POSTGRES_USER": "freesdn",
            **env,
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize("by_an_older_version", [False, True])
def test_a_first_copy_that_was_cut_short_is_made_again(
    tmp_path: Path, by_an_older_version: bool
) -> None:
    """E1122: a standby stopped during its first copy found a PG_VERSION at the next start,
    took the copy for complete and failed in PostgreSQL, for ever."""
    cut = _start(tmp_path, CUT="1")
    assert cut.returncode != 0
    if by_an_older_version:  # which left no mark
        (tmp_path / "18" / "docker.copying").unlink()
    again = _start(tmp_path)
    assert again.returncode == 0, again.stderr
    assert again.stdout.endswith("started\n")
    assert (tmp_path / "18" / "copies").read_text().count("copied") == 2


def test_a_complete_standby_is_never_copied_again(tmp_path: Path) -> None:
    """Its data may be all there is after a failover."""
    assert _start(tmp_path).returncode == 0
    mine = tmp_path / "18" / "docker" / "written-after-the-failover"
    mine.write_text("data")
    (tmp_path / "18" / "docker" / "standby.signal").unlink()
    again = _start(tmp_path)
    assert again.returncode == 0, again.stderr
    assert mine.read_text() == "data"
    assert (tmp_path / "18" / "copies").read_text().count("copied") == 1
