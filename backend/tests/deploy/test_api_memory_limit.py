# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The API container's memory limit fits its server processes (E1536).

Pro shipped 1 GB for two processes that need up to 550 MB each: on the lab stack the kernel
killed one in the middle of a sign-in (2026-12-26). An installation keeps its own env file
over an update, so the entrypoint warns when the limit is too low."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
ENTRYPOINT = ROOT / "backend" / "docker-entrypoint.sh"
PER_PROCESS, BESIDE = 550, 150


def _mib(text: str) -> int:
    number, unit = re.fullmatch(r"(\d+)([MG])", text).groups()
    return int(number) * (1024 if unit == "G" else 1)


def _set_in(path: Path, name: str) -> str | None:
    found = re.search(rf"^{name}=(\S+)", path.read_text(encoding="utf-8"), re.M)
    return found.group(1) if found else None


def _compose_default(name: str) -> str:
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    return re.search(rf"\$\{{{name}:-(\w+)\}}", text).group(1)


@pytest.mark.parametrize("tier", ["lite", "pro", "max", "dev", None])
def test_the_limit_fits_the_server_processes(tier: str | None) -> None:
    values = {
        name: (_set_in(ROOT / f".env.{tier}.example", name) if tier else None)
        or _compose_default(name)
        for name in ("API_MEM_LIMIT", "WEB_CONCURRENCY")
    }
    need = int(values["WEB_CONCURRENCY"]) * PER_PROCESS + BESIDE
    assert _mib(values["API_MEM_LIMIT"]) >= need, values


def _run(
    tmp_path: Path, name: str, then: str, limit: str | None, processes: str, **more: str
) -> subprocess.CompletedProcess[str]:
    """The entrypoint's function ``name``, and ``then`` after it. ``$1`` is the limit's file."""
    script = ENTRYPOINT.read_text(encoding="utf-8")
    function = re.search(rf"^{name}\(\) \{{.*?^\}}$", script, re.M | re.S).group(0)
    limit_file = tmp_path / "memory.max"
    if limit is not None:
        limit_file.write_text(limit + "\n", encoding="utf-8")
    return subprocess.run(
        ["sh", "-e", "-c", f"{function}\n{then}", "sh", str(limit_file)],
        env={"PATH": "/usr/bin:/bin", "WEB_CONCURRENCY": processes, **more},
        capture_output=True,
        text=True,
        check=True,
    )


def _warning(tmp_path: Path, limit: str | None, processes: str) -> str:
    name = "warn_if_memory_is_short"
    ran = _run(tmp_path, name, f'{name} "$1"\necho started', limit, processes)
    assert ran.stdout == "started\n"  # it warns, and never keeps the server from starting
    return ran.stderr


def test_a_limit_from_an_old_env_file_is_named_at_the_start(tmp_path: Path) -> None:
    said = _warning(tmp_path, str(1024**3), "2")
    assert "may use 1024 MB" in said
    assert "API_MEM_LIMIT to 1250M" in said


@pytest.mark.parametrize(
    ("limit", "processes"),
    [(str(1536 * 1024**2), "2"), (str(768 * 1024**2), "1"), ("max", "2"), (None, "2"), ("1", "x")],
)
def test_a_limit_that_fits_or_cannot_be_read_says_nothing(
    tmp_path: Path, limit: str | None, processes: str
) -> None:
    assert _warning(tmp_path, limit, processes) == ""


def test_the_entrypoint_asks_before_the_server_starts() -> None:
    script = ENTRYPOINT.read_text(encoding="utf-8")
    call = script.index("\nwarn_if_memory_is_short /sys/fs/cgroup/memory.max\n")
    assert call < script.index("\nexec gunicorn ")


def _requests(tmp_path: Path, limit: str | None, processes: str, **more: str) -> str:
    (line,) = re.findall(r"^export GUNICORN_MAX_REQUESTS=.*$", ENTRYPOINT.read_text("utf-8"), re.M)
    then = line.replace("/sys/fs/cgroup/memory.max", '"$1"') + '\necho "$GUNICORN_MAX_REQUESTS"'
    ran = _run(tmp_path, "requests_per_process", then, limit, processes, **more)
    assert ran.stderr == ""
    return ran.stdout.strip()


LITE = str(768 * 1024**2)


def test_the_only_process_of_lite_is_not_replaced_by_a_number_of_requests(tmp_path: Path) -> None:
    """E1739: nobody answered while it was, for about 15 seconds every 1,000 requests."""
    assert _requests(tmp_path, LITE, "1") == "0"
    assert _requests(tmp_path, LITE, "1", GUNICORN_MAX_REQUESTS="") == "0"  # as compose passes it
    assert _requests(tmp_path, LITE, "1", GUNICORN_MAX_REQUESTS="5000") == "5000"
    assert _set_in(ROOT / ".env.lite.example", "GUNICORN_MAX_REQUESTS") is None
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "GUNICORN_MAX_REQUESTS: ${GUNICORN_MAX_REQUESTS:-}\n" in compose


@pytest.mark.parametrize(
    ("limit", "processes"),
    [
        (str(1536 * 1024**2), "2"),  # the other one answers
        (str(3 * 1024**3), "4"),
        (str(512 * 1024**2), "1"),  # too small for its memory to be the measure
        ("max", "1"),  # no limit to come near to
        (None, "1"),
    ],
)
def test_every_other_process_still_is(tmp_path: Path, limit: str | None, processes: str) -> None:
    assert _requests(tmp_path, limit, processes) == "1000"


def test_the_server_and_the_entrypoint_count_with_the_same_sizes() -> None:
    from app import server_worker

    mib = server_worker.MIB
    assert (PER_PROCESS * mib, BESIDE * mib) == (
        server_worker.MEMORY_PER_PROCESS,
        server_worker.MEMORY_BESIDE,
    )
    assert f"-ge {PER_PROCESS + BESIDE} ]" in ENTRYPOINT.read_text(encoding="utf-8")
    assert server_worker.memory_share(LITE + "\n", 1) == 618 * mib
    assert server_worker.memory_share(str(1536 * mib), 2) == 693 * mib
    for limit, processes in (("max\n", 1), ("", 1), (str(512 * mib), 1), (str(1024 * mib), 2)):
        assert server_worker.memory_share(limit, processes) is None
