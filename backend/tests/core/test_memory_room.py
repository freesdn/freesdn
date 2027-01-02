# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1914: what the container of this process may still take."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core import memory_room as room

STAT = "anon 600\nfile 300\nshmem 100\ninactive_file 120\nactive_file 80\n"


@pytest.fixture
def cgroup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(room, "_CGROUP", tmp_path)
    (tmp_path / "memory.max").write_text("1500\n")
    (tmp_path / "memory.current").write_text("1000\n")
    (tmp_path / "memory.stat").write_text(STAT)
    return tmp_path


def test_what_is_kept_of_files_counts_as_free(cgroup: Path) -> None:
    assert room.memory_room() == 1500 - (1000 - 200)


def test_a_full_container_has_none(cgroup: Path) -> None:
    (cgroup / "memory.max").write_text("700\n")
    assert room.memory_room() == 0


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("memory.max", "max\n"),
        ("memory.max", None),
        ("memory.current", None),
        ("memory.stat", "anon 600\n"),
        ("memory.stat", "not what we know\n"),
    ],
)
def test_without_a_limit_or_an_answer_nobody_is_refused(
    cgroup: Path, name: str, text: str | None
) -> None:
    if text is None:
        (cgroup / name).unlink()
    else:
        (cgroup / name).write_text(text)
    assert room.memory_room() is None


def test_giving_back_is_harmless_everywhere() -> None:
    room.give_back()
