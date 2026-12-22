# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every outside base image is pinned by its digest (SORT bug 143).

A registry tag can be moved: a build that names ``python:3.14.10-alpine3.24`` runs
whatever the tag points at on that day, in every appliance that builds. Each ``FROM``
that names an outside image therefore ends in ``@sha256:<digest>`` (the multi-platform
index, so each architecture still gets its own image), and a version build argument
that feeds a ``FROM`` carries the digest in its default, in the Dockerfile and wherever
compose passes the argument. Bumps land on dev main, tag and digest together. The OS
refresh (``FREESDN_OS_REFRESH``) still upgrades a pinned base's packages at install.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[3]
DOCKERFILES = sorted(
    {
        *APP.glob("docker/Dockerfile.*"),
        *APP.glob("docker/qualification/Dockerfile*"),
        *APP.glob("backend/Dockerfile*"),
        *APP.glob("frontend/Dockerfile*"),
        *APP.glob("website/Dockerfile*"),
    }
)
COMPOSE = sorted(APP.glob("docker-compose*.yml"))
FROM = re.compile(
    r"^FROM\s+(?:--platform=\S+\s+)?(?P<image>\S+)(?:\s+AS\s+(?P<stage>\S+))?$", re.IGNORECASE
)
ARG = re.compile(r"^ARG\s+(?P<name>\w+)(?:=(?P<value>\S*))?$")
PINNED = re.compile(r"@sha256:[0-9a-f]{64}$")


def _from_args(text: str) -> dict[str, str]:
    """The ARG defaults declared before the first FROM (the only ones a FROM sees)."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if FROM.match(line):
            break
        arg = ARG.match(line)
        if arg:
            found[arg["name"]] = arg["value"] or ""
    return found


def _base_args(text: str) -> dict[str, str]:
    """The ARG defaults a FROM line names (a base image version)."""
    args = _from_args(text)
    used = {
        name
        for line in text.splitlines()
        if (match := FROM.match(line.strip()))
        for name in re.findall(r"\$\{?(\w+)", match["image"])
    }
    return {name: value for name, value in args.items() if name in used}


def _unpinned(text: str) -> list[str]:
    """The outside images a Dockerfile names without a digest."""
    args = _from_args(text)
    stages: set[str] = set()
    bad: list[str] = []
    for line in text.splitlines():
        match = FROM.match(line.strip())
        if not match:
            continue
        image = match["image"]
        if image.lower() not in stages:
            resolved = re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: args.get(m[1] or m[2], ""), image)
            if not PINNED.search(resolved):
                bad.append(image)
        if match["stage"]:
            stages.add(match["stage"].lower())
    return bad


def test_the_check_finds_an_unpinned_base() -> None:
    text = (
        "ARG PG=18.6-trixie\n"
        "FROM golang:1.27@sha256:" + "a" * 64 + " AS builder\n"
        "FROM builder AS again\n"
        "FROM python:3.14-alpine\n"
        "FROM postgres:${PG}\n"
    )
    assert _unpinned(text) == ["python:3.14-alpine", "postgres:${PG}"]
    assert _unpinned("ARG PG=18.6-trixie@sha256:" + "b" * 64 + "\nFROM postgres:${PG}\n") == []


@pytest.mark.skipif(not DOCKERFILES, reason="Dockerfiles not present")
def test_every_outside_base_image_is_pinned_by_digest() -> None:
    bad = {
        str(path.relative_to(APP)): found
        for path in DOCKERFILES
        if (found := _unpinned(path.read_text(encoding="utf-8")))
    }
    assert bad == {}, (
        "Pin these base images by digest (tag@sha256:<index digest>; "
        "`docker buildx imagetools inspect <tag>` prints it):\n"
        + "\n".join(f"  {rel}: {', '.join(images)}" for rel, images in bad.items())
    )


@pytest.mark.skipif(not (DOCKERFILES and COMPOSE), reason="Dockerfiles or compose not present")
def test_compose_passes_the_pinned_version_defaults() -> None:
    """Compose build arguments win over the Dockerfile's default, so theirs are pinned too."""
    version_args = {
        name: value
        for path in DOCKERFILES
        for name, value in _base_args(path.read_text(encoding="utf-8")).items()
    }
    seen = 0
    for path in COMPOSE:
        text = path.read_text(encoding="utf-8")
        for name, value in version_args.items():
            pattern = rf"^\s+{name}:\s*\$\{{\w+:-(?P<default>[^}}]+)\}}"
            for found in re.finditer(pattern, text, re.MULTILINE):
                seen += 1
                assert found["default"] == value, (
                    f"{path.name} passes {name}={found['default']!r} by default, but the "
                    f"Dockerfile's pinned default is {value!r}"
                )
                assert PINNED.search(value), f"{name}={value!r} is not pinned by digest"
    assert seen >= 7, f"expected the 7 version build arguments in compose, found {seen}"
