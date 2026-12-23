# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E406: every documented setting reaches the app, or is named here with the reason.

The compose files have no ``env_file``: a setting the shared environment block does not
name never gets into a container. ``LLM_GLOBALLY_ENABLED=true`` in .env, the first step of
the AI pages, changed nothing, and neither did the password rules, the session lengths,
the rate limits, the push keys and the audit key.
"""

from __future__ import annotations

import pathlib
import re
from typing import Any

import pytest
from pydantic import TypeAdapter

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

# Documented, and not taken from .env by the containers, on purpose.
NOT_PASSED = {
    "ALGORITHM": "fixed; the tokens are HS256",
    "ALLOW_PRIVATE_CONTROLLER_HOSTS": "for UniFi only; its page shows the override file",
    "API_V1_PREFIX": "the edge, the frontend and the agents use this path as it is",
    "APP_VERSION": "the version of the code",
    "BACKUP_ALLOW_PLAINTEXT": "set for the pg-backup container; the app encrypts its own",
    "DEBUG": "refused in production; the dev overlay sets it",
    "EVIDENCE_DIR": "the volume is mounted at the default path",
    "FABRIC_ARTIFACT_DURABLE_DIR": "the volume is mounted at the default path",
    "OMADA_READ_ONLY": "retired; ADAPTER_READ_ONLY governs every adapter",
    "PLUGIN_DIR": "the volume is mounted at the default path",
    "POSTGRES_DB": "inside DATABASE_URL",
    "POSTGRES_HOST": "inside DATABASE_URL (DB_HOST)",
    "POSTGRES_PORT": "inside DATABASE_URL (DB_PORT)",
    "POSTGRES_USER": "inside DATABASE_URL",
    "REDIS_DB": "inside REDIS_URL",
    "REDIS_MASTER_NAME": "set by docker-compose.ha.yml",
    "REDIS_PORT": "inside REDIS_URL",
    "REDIS_SENTINELS": "set by docker-compose.ha.yml",
}

# The compose default differs from the code's on purpose (each says why in compose).
OTHER_DEFAULT = {
    "ADAPTER_READ_ONLY",
    "CORS_ORIGINS",
    "ENVIRONMENT",
    "FREESDN_AGENT_RELEASE_DIR",
    "LOG_LEVEL",
    "PROXMOX_UPLOAD_DIR",
    "PUBLIC_BASE_URL",
    "STRICT_STARTUP",
}


def _environment(service: str) -> dict[str, Any]:
    assert ROOT is not None
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return dict(compose["services"][service]["environment"])


def _read_by_the_app() -> set[str]:
    """Every setting the app knows: a field of ``Settings``, or read from the environment."""
    assert ROOT is not None
    names = {name for name in Settings.model_fields if name.isupper()}
    read = re.compile(r'os\.(?:getenv|environ\.get)\(\s*"([A-Z][A-Z0-9_]+)"')
    for path in (ROOT / "backend" / "app").rglob("*.py"):
        names |= set(read.findall(path.read_text(encoding="utf-8")))
    return names


def _documented() -> set[str]:
    assert ROOT is not None
    pages = list((ROOT / "website-docs" / "src" / "content" / "docs").rglob("*.md*"))
    pages += list(ROOT.glob(".env*.example"))
    assert pages
    words: set[str] = set()
    for page in pages:
        words |= set(re.findall(r"\b[A-Z][A-Z0-9_]{3,}\b", page.read_text(encoding="utf-8")))
    return words


def test_every_documented_setting_reaches_the_app() -> None:
    documented = _documented() & _read_by_the_app()
    assert "ADAPTER_READ_ONLY" in documented
    # Only the documentation names this one, and the public server repository does not hold it.
    if (ROOT / "website-docs").is_dir():
        assert "LLM_GLOBALLY_ENABLED" in documented
    missing = sorted(documented - set(_environment("api")) - set(NOT_PASSED))
    assert not missing, f"documented, but docker-compose.yml never passes: {missing}"


def test_the_override_the_startup_message_names_reaches_the_app() -> None:
    """E557: the API refuses to start under another key, and names this way out."""
    given = _environment("api").get("ALLOW_CREDENTIAL_KEY_MISMATCH")
    assert given == "${ALLOW_CREDENTIAL_KEY_MISMATCH:-false}"


def test_no_example_offers_the_unsigned_catalog_switch() -> None:
    """E556: it counts only where no publisher key is pinned, and compose always pins one."""
    key = str(_environment("api")["MARKETPLACE_PUBLISHER_PUBLIC_KEY"])
    assert re.fullmatch(r"\$\{MARKETPLACE_PUBLISHER_PUBLIC_KEY:-[0-9a-f]{64}\}", key)
    assert ROOT is not None
    for example in ROOT.glob(".env*.example"):
        text = example.read_text(encoding="utf-8")
        assert not re.search(r"(?m)^#?\s*MARKETPLACE_ALLOW_UNSIGNED=", text), example.name


def test_the_reasons_name_settings_that_are_really_not_passed() -> None:
    stale = sorted(set(NOT_PASSED) & set(_environment("api")))
    assert not stale, f"passed after all: {stale}"


def test_an_install_that_sets_nothing_keeps_the_defaults_of_the_code() -> None:
    """The default in compose is the code's, and never an empty text where the code
    expects a number or a boolean: the app would not start."""
    wrong: list[str] = []
    for name, value in _environment("api").items():
        field = Settings.model_fields.get(name)
        given = re.fullmatch(r"\$\{" + name + r":-(.*)\}", str(value))
        if field is None or given is None or name in OTHER_DEFAULT:
            continue
        parsed = TypeAdapter(field.annotation).validate_python(given.group(1))
        if (parsed or None) != (field.default or None):
            wrong.append(f"{name}: compose {given.group(1)!r}, code {field.default!r}")
    assert not wrong, wrong


@pytest.mark.parametrize("service", ["worker", "worker-io", "scheduler"])
def test_the_workers_get_what_the_api_gets(service: str) -> None:
    """Token budgets, retention, push and the audit chain run there too."""
    env = _environment(service)
    for name in ("LLM_GLOBALLY_ENABLED", "CAMERA_EVENT_RETENTION_DAYS", "AUDIT_HMAC_KEY"):
        assert env[name] == _environment("api")[name]
