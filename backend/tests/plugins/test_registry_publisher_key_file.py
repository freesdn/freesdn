# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The registry's new signing key is private from its first byte and never replaces one.

Security review 2026-12-12: ``registry/build.py --generate-key`` wrote the key with the
default file mode (world-readable under a 022 umask) and with no exclusive create, so a
file that appeared after the existence check was silently replaced. Skips in a
backend-only checkout, where registry/ is absent.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import stat
import sys

import pytest


def _load_builder():
    for parent in pathlib.Path(__file__).resolve().parents:
        candidate = parent / "registry" / "build.py"
        if candidate.is_file():
            spec = importlib.util.spec_from_file_location("_registry_build_key", candidate)
            assert spec and spec.loader
            module = importlib.util.module_from_spec(spec)
            sys.modules["_registry_build_key"] = module
            spec.loader.exec_module(module)
            return module
    return None


builder = _load_builder()
pytestmark = pytest.mark.skipif(builder is None, reason="registry/ is not in this checkout")


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX")
def test_a_new_key_is_readable_by_its_owner_only(tmp_path: pathlib.Path) -> None:
    old = os.umask(0o022)  # the usual umask, under which a default write is world-readable
    try:
        key = tmp_path / "publisher.key"
        builder._generate_key(key)
    finally:
        os.umask(old)
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert len(key.read_bytes()) == 32  # a raw Ed25519 private key


def test_a_key_already_there_is_never_replaced(tmp_path: pathlib.Path) -> None:
    key = tmp_path / "publisher.key"
    key.write_bytes(b"the registry's real identity")
    with pytest.raises(FileExistsError):
        builder._generate_key(key)
    assert key.read_bytes() == b"the registry's real identity"
