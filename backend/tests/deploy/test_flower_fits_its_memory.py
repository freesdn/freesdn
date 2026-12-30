# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Flower, the task monitor of Pro and Max, keeps what it remembers inside its limit.

It keeps the last 100,000 tasks by default. A lab server with thirteen devices ran 3,000 tasks an
hour, and Flower grew by 20 MB in each of them: from 200 MB at the start past its 512 MB on the
first day, and the kernel killed it.
"""

import pathlib
import re

import pytest

yaml = pytest.importorskip("yaml")

COMPOSE = next(
    (
        parent / "docker-compose.yml"
        for parent in pathlib.Path(__file__).resolve().parents
        if (parent / "docker-compose.yml").is_file()
    ),
    None,
)
# Measured on 21,613 tasks: 7 kB each. At the start, with nothing to remember, 200 MB.
KB_PER_TASK, MB_AT_START = 7, 200


def _mb(value: str) -> int:
    number, unit = re.fullmatch(r"(?:\$\{\w+:-)?(\d+)([MG])\}?", value).groups()
    return int(number) * (1024 if unit == "G" else 1)


@pytest.mark.skipif(COMPOSE is None, reason="no docker-compose.yml in this checkout")
def test_flower_remembers_only_what_its_memory_holds() -> None:
    from flower import options as _defined  # noqa: F401  (declares the options)
    from tornado.options import options

    flower = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["flower"]
    given = dict(word[2:].split("=", 1) for word in flower["command"] if word.startswith("--"))
    assert given.keys() <= options.as_dict().keys(), "Flower does not know this option"

    kept = int(given.get("max_tasks", options.as_dict()["max_tasks"]))
    limit = _mb(flower["deploy"]["resources"]["limits"]["memory"])
    # Half of the limit stays free for its pages, which build a list of these tasks.
    assert MB_AT_START + kept * KB_PER_TASK / 1024 < limit * 0.6
