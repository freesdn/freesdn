# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The build tools an image fetches are pinned by hash (SORT bug 143, part 2).

npm, pnpm and Poetry used to come from a registry lookup at build time
(``npm install -g npm@12.2.2``, ``pip install poetry==2.5.1`` with its dependencies
unpinned), so a build took whatever the registry served that day. Now:

- a remote ``ADD`` carries ``--checksum=sha256:...``;
- a global npm install takes only a local tarball (fetched by such an ``ADD``);
- a pip install runs with ``--require-hashes``: Poetry and every package it needs come
  from backend/poetry-requirements.txt (scripts/pin_poetry_requirements.py writes it).

To bump npm or pnpm: ``npm view <tool>@<version> dist.tarball dist.integrity``, fetch
the tarball, check it against the integrity, and put its sha256 in the ``ADD``.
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
BACKEND_DOCKERFILE = APP / "backend" / "Dockerfile"
REQUIREMENTS = APP / "backend" / "poetry-requirements.txt"
REMOTE_ADD = re.compile(r"^ADD\s+(?P<flags>(?:--\S+\s+)*)(?P<source>https?://\S+)", re.I)
CHECKSUM = re.compile(r"--checksum=sha256:[0-9a-f]{64}(?:\s|$)")
SEGMENT_SPLIT = re.compile(r"&&|\|\||;|\|")
NPM_INSTALL = re.compile(r"^npm\s+(?:install|i|add)\b(?P<args>.*)$")
PIP_INSTALL = re.compile(r"\bpip3?[\"']?\s+install\b")


def _instructions(text: str) -> list[str]:
    """Dockerfile instructions with their continuation lines joined."""
    found: list[str] = []
    current = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#") or (not current and not line):
            continue
        if line.endswith("\\"):
            current += line[:-1] + " "
            continue
        found.append(current + line)
        current = ""
    if current:
        found.append(current)
    return found


def _problems(text: str) -> list[str]:
    bad: list[str] = []
    for instruction in _instructions(text):
        add = REMOTE_ADD.match(instruction)
        if add and not CHECKSUM.search(add["flags"]):
            bad.append(f"ADD without a sha256 checksum: {add['source']}")
        if not instruction.upper().startswith("RUN "):
            continue
        for segment in SEGMENT_SPLIT.split(instruction[4:]):
            segment = " ".join(segment.split())
            npm = NPM_INSTALL.match(segment)
            if npm:
                args = npm["args"].split()
                if "-g" in args or "--global" in args:
                    specs = [a for a in args if not a.startswith("-")]
                    for spec in specs:
                        if not (spec.startswith("/") and spec.endswith(".tgz")):
                            bad.append(f"global npm install from the registry: {spec}")
            if PIP_INSTALL.search(segment) and "--require-hashes" not in segment.split():
                bad.append(f"pip install without --require-hashes: {segment}")
    return bad


def test_the_check_finds_unpinned_tools() -> None:
    text = (
        "FROM x\n"
        "ADD https://example.org/a.tgz /tmp/a.tgz\n"
        "ADD --checksum=sha256:" + "c" * 64 + " \\\n    https://example.org/b.tgz /tmp/b.tgz\n"
        "RUN npm install -g npm@12.2.2 && npm install -g /tmp/b.tgz\n"
        "RUN npm ci && npm i --global pnpm\n"
        'RUN python3 -m venv /v && /v/bin/pip install "poetry==2.5.1"\n'
        "RUN /v/bin/pip install --require-hashes -r /tmp/r.txt\n"
        'RUN "$POETRY_HOME/bin/pip" install --no-cache-dir "poetry==${POETRY_VERSION}"\n'
    )
    assert _problems(text) == [
        "ADD without a sha256 checksum: https://example.org/a.tgz",
        "global npm install from the registry: npm@12.2.2",
        "global npm install from the registry: pnpm",
        'pip install without --require-hashes: /v/bin/pip install "poetry==2.5.1"',
        "pip install without --require-hashes: "
        '"$POETRY_HOME/bin/pip" install --no-cache-dir "poetry==${POETRY_VERSION}"',
    ]


@pytest.mark.skipif(not DOCKERFILES, reason="Dockerfiles not present")
def test_no_image_fetches_a_build_tool_unpinned() -> None:
    bad = {
        str(path.relative_to(APP)): found
        for path in DOCKERFILES
        if (found := _problems(path.read_text(encoding="utf-8")))
    }
    assert bad == {}, "\n".join(f"{rel}: {'; '.join(items)}" for rel, items in bad.items())


def _requirements() -> dict[str, tuple[str, list[str]]]:
    pins: dict[str, tuple[str, list[str]]] = {}
    for block in re.split(r"\n(?=[A-Za-z0-9])", REQUIREMENTS.read_text(encoding="utf-8")):
        lines = [ln for ln in block.splitlines() if ln.strip() and not ln.startswith("#")]
        if not lines:
            continue
        head = lines[0].rstrip("\\ ").strip()
        name, _, version = head.partition("==")
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", block)
        assert version and hashes, f"{head}: needs ==<version> and at least one sha256 hash"
        assert name.lower() not in pins, f"{name} is pinned twice"
        pins[name.lower()] = (version, hashes)
    return pins


@pytest.mark.skipif(not REQUIREMENTS.is_file(), reason="backend not present")
def test_poetry_comes_from_the_hashed_requirements() -> None:
    dockerfile = BACKEND_DOCKERFILE.read_text(encoding="utf-8")
    version = re.search(r"\bPOETRY_VERSION=(\S+)", dockerfile)
    assert version, "backend/Dockerfile sets no POETRY_VERSION"
    pins = _requirements()
    assert pins.get("poetry", ("", []))[0] == version[1], (
        f"poetry-requirements.txt pins poetry {pins.get('poetry', ('none',))[0]}, the "
        f"Dockerfile says {version[1]}: rerun scripts/pin_poetry_requirements.py"
    )
    assert len(pins) > 10, "Poetry's own dependencies are missing from the pins"
    install = next(
        i
        for i in _instructions(dockerfile)
        if i.startswith("RUN ") and "poetry-requirements.txt" in i
    )
    assert "COPY poetry-requirements.txt" in dockerfile
    for flag in ("--require-hashes", "--only-binary=:all:", "-r /tmp/poetry-requirements.txt"):
        assert flag in install, f"the Poetry install lost {flag}"
