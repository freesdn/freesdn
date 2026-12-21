# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The PostgreSQL entrypoint's connection limit, run for real (gate 03
follow-up): the limit Compose passes is a floor, a cluster configured for more keeps
its own, and a limit that cannot be read is said, not silently replaced by the floor.

The script runs as shipped, with its two image paths (the runtime marker and the
upstream entrypoint) pointed at stand-ins, and ``postgres`` and ``gosu`` stood in on
PATH."""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "docker" / "postgres" / "runtime-entrypoint.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _run(tmp_path: pathlib.Path, limit: str | None) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "postgres").write_text(
        '#!/bin/sh\nif [ -n "$FAKE_LIMIT" ]; then echo "$FAKE_LIMIT"; else exit 1; fi\n'
    )
    (bin_dir / "gosu").write_text('#!/bin/sh\nshift\nexec "$@"\n')
    upstream = tmp_path / "upstream.sh"
    upstream.write_text('#!/bin/sh\necho "UPSTREAM $*"\n')
    for f in (bin_dir / "postgres", bin_dir / "gosu", upstream):
        f.chmod(0o755)
    runtime = tmp_path / "runtime"
    runtime.write_text("glibc-test\n")
    data = tmp_path / "data"
    data.mkdir()
    (data / "PG_VERSION").write_text("18\n")
    (data / "FREESDN_RUNTIME").write_text("glibc-test\n")

    script = SCRIPT.read_text(encoding="utf-8")
    for image_path, stand_in in (
        ("/usr/local/share/freesdn-database-runtime", runtime),
        ("/usr/local/bin/docker-entrypoint-upstream.sh", upstream),
    ):
        assert image_path in script
        script = script.replace(image_path, str(stand_in))
    copy = tmp_path / "entrypoint.sh"
    copy.write_text(script)

    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "PGDATA": str(data),
        "PG_MAJOR": "18",
    }
    if limit is not None:
        env["FAKE_LIMIT"] = limit
    return subprocess.run(
        ["bash", str(copy), "postgres", "-c", "max_connections=200"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


@pytest.mark.skipif(
    any(pathlib.Path("/var/lib/postgresql").glob("**/PG_VERSION")),
    reason="a real data layout here makes the script refuse",
)
@pytest.mark.parametrize(
    ("limit", "passed", "said"),
    [
        ("300", "max_connections=300", "keeping its limit"),
        ("100", "max_connections=200", None),
        (None, "max_connections=200", "could not read the cluster's own connection limit"),
    ],
    ids=["the cluster allows more", "the cluster allows less", "the limit cannot be read"],
)
def test_the_connection_limit_compose_passes_is_a_floor(
    tmp_path: pathlib.Path, limit: str | None, passed: str, said: str | None
) -> None:
    run = _run(tmp_path, limit)
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == f"UPSTREAM postgres -c {passed}"
    if said is None:
        assert "connection" not in run.stderr
    else:
        assert said in run.stderr


def _run_new(tmp_path: pathlib.Path, conf: str | None) -> subprocess.CompletedProcess[str]:
    """A first start: no cluster in PGDATA yet, ``custom.conf`` holding ``conf``."""
    upstream = tmp_path / "upstream.sh"
    upstream.write_text('#!/bin/sh\necho "UPSTREAM $*"\n')
    upstream.chmod(0o755)
    runtime = tmp_path / "runtime"
    runtime.write_text("glibc-test\n")
    data = tmp_path / "data"
    data.mkdir()
    custom = tmp_path / "custom.conf"
    if conf is not None:
        custom.write_text(conf)

    script = SCRIPT.read_text(encoding="utf-8")
    for image_path, stand_in in (
        ("/usr/local/share/freesdn-database-runtime", runtime),
        ("/usr/local/bin/docker-entrypoint-upstream.sh", upstream),
        ("/etc/postgresql/conf.d/custom.conf", custom),
    ):
        assert image_path in script
        script = script.replace(image_path, str(stand_in))
    copy = tmp_path / "entrypoint.sh"
    copy.write_text(script)
    return subprocess.run(
        ["bash", str(copy), "postgres", "-c", "max_connections=200"],
        capture_output=True,
        text=True,
        env={"PATH": os.environ.get("PATH", ""), "PGDATA": str(data), "PG_MAJOR": "18"},
        timeout=30,
        check=False,
    )


@pytest.mark.parametrize(
    ("conf", "passed"),
    [
        ("max_connections = 500\n", "max_connections=500"),
        (
            "# max_connections = 900\nMAX_CONNECTIONS '700'  # the last one wins\n"
            "max_connections=600",
            "max_connections=600",
        ),
        ("max_connections = 100\n", "max_connections=200"),
        ("shared_buffers = 128MB\n", "max_connections=200"),
        (None, "max_connections=200"),
        # 12-18 review: PostgreSQL reads a leading zero as octal. '0300' is 192, under
        # the floor (taken as 300 and passed on, it lowered it); '0700' is 448.
        ("max_connections = '0300'\n", "max_connections=200"),
        ("max_connections = 0700\n", "max_connections=448"),
        ("max_connections = 0900\n", "max_connections=200"),
    ],
    ids=[
        "more",
        "read as PostgreSQL reads it",
        "less",
        "not set",
        "no custom.conf",
        "octal under the floor",
        "octal over the floor",
        "not a number PostgreSQL reads",
    ],
)
def test_a_new_cluster_keeps_a_larger_limit_custom_conf_sets(
    tmp_path: pathlib.Path, conf: str | None, passed: str
) -> None:
    """SORT row 8: on a first start there is no cluster to ask, and the floor on the
    command line beat a larger limit custom.conf sets."""
    run = _run_new(tmp_path, conf)
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == f"UPSTREAM postgres -c {passed}"
    assert ("custom.conf allows" in run.stderr) is (passed != "max_connections=200")
