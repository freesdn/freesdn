# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Our Prometheus is built without the ways to find targets that FreeSDN does not use.

The image is built on the operator's machine, at an update beside the running FreeSDN. With
the libraries of every cloud the compiler took 6 GB of memory, more than a machine with the
8 GB of the Pro tier has left (E1782).
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

DOCKER = Path(__file__).resolve().parents[3] / "docker"
#: What stays in the binary when every optional one is left out.
ALWAYS_KEPT = {"static", "file", "http"}


def _tags() -> set[str]:
    text = (DOCKER / "Dockerfile.prometheus").read_text(encoding="utf-8")
    found = re.findall(r"-tags=(\S+)", text)
    assert len(found) == 1
    return set(found[0].split(","))


def _ways_to_find_targets(node: object) -> set[str]:
    if isinstance(node, dict):
        own = {m[1] for key in node if (m := re.fullmatch(r"(\w+?)(?:_sd)?_configs", str(key)))}
        own -= {"scrape", "relabel", "metric_relabel", "alert_relabel", "write_relabel"}
        return own.union(*(_ways_to_find_targets(value) for value in node.values()))
    if isinstance(node, list):
        return set().union(*(_ways_to_find_targets(value) for value in node))
    return set()


def test_the_libraries_of_the_clouds_are_left_out() -> None:
    assert {"netgo", "builtinassets", "remove_all_sd"} <= _tags()


def test_every_way_the_shipped_configuration_uses_is_built_in() -> None:
    kept = ALWAYS_KEPT | {
        m[1] for tag in _tags() if (m := re.fullmatch(r"enable_(\w+)_sd", tag))
    }
    files = sorted((DOCKER / "prometheus").rglob("*.yml"))
    assert files
    used: set[str] = set()
    for path in files:
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            used |= _ways_to_find_targets(document)
    assert "static" in used
    assert used <= kept
