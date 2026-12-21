# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every deploy-owner allowlist reaches the app containers.

The app reads four ``*_ALLOWED_HOSTS`` settings, and the compose file passed two of
them (found on the lab, 2026-12-10, while setting up a webhook receiver): an operator
who set ``NOTIFICATION_ALLOWED_HOSTS`` for a self-hosted ntfy or Gotify got nothing,
and the provider stayed refused. The compose file has no ``env_file``, so a setting
reaches the containers only through the shared environment block.
"""

from __future__ import annotations

import pathlib

import pytest

from app.core.config import Settings

yaml = pytest.importorskip("yaml")


def _repo_dir() -> pathlib.Path | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / "docker-compose.yml").is_file() and (parent / "backend").is_dir():
            return parent
    return None


ROOT = _repo_dir()
pytestmark = pytest.mark.skipif(
    ROOT is None, reason="compose files are not in this checkout (backend-only mount)"
)

APP_SERVICES = ("api", "worker", "worker-io")


def test_every_allowed_hosts_setting_is_passed_to_the_app_containers() -> None:
    assert ROOT is not None
    names = sorted(n for n in Settings.model_fields if n.endswith("_ALLOWED_HOSTS"))
    assert "NOTIFICATION_ALLOWED_HOSTS" in names
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for service in APP_SERVICES:
        env = compose["services"][service]["environment"]
        missing = [n for n in names if n not in env]
        assert not missing, f"{service} never receives {missing}"
        for name in names:
            assert env[name] == f"${{{name}:-}}", (service, name)
