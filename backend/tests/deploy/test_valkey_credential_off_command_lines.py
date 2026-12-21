# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Valkey's credential is never on a command line (security review 2026-12-12).

The shipped compose started Valkey with ``--requirepass`` and ``--masterauth`` holding
the credential (interpolated into the container's command) and checked its health every
ten seconds with ``valkey-cli -a <credential>``: a new process whose arguments any local
user of the host could read in the process list. Valkey now reads the credential from a
private file its entrypoint writes (as the HA tiers' entrypoint already did), and every
health check passes it in ``REDISCLI_AUTH``.

Checked live on the valkey 9.1.3-alpine image (2026-12-17): authentication with a
credential holding a quote, a backslash and a space; the server running as ``valkey``;
the file mode 600; no host process command line and no container command holding it;
a credential with a line break refused.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

import pytest

yaml = pytest.importorskip("yaml")


def _repo_root() -> pathlib.Path | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / "docker-compose.yml").is_file():
            return parent
    return None


ROOT = _repo_root()

pytestmark = pytest.mark.skipif(
    ROOT is None, reason="docker-compose.yml is not in this checkout (backend-only mount)"
)

SCRIPT = "docker/redis/standalone-entrypoint.sh"
#: A credential passed as an argument: the server's options and the client's ``-a``.
ON_A_COMMAND_LINE = re.compile(r"--requirepass|--masterauth|(^|\s)-a(\s|$)")


def _text(value: object) -> str:
    if isinstance(value, list):
        return " ".join(str(v) for v in value)
    return str(value or "")


def _valkey_commands() -> list[tuple[str, str, str]]:
    """Every Valkey service's command and health check, per compose file."""
    assert ROOT is not None
    found = []
    for path in sorted(ROOT.glob("docker-compose*.yml")):
        services = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("services") or {}
        for name, service in services.items():
            service = service or {}
            command = _text(service.get("command"))
            health = _text((service.get("healthcheck") or {}).get("test"))
            if re.search(r"valkey|redis-(server|cli)", command + " " + health):
                found.append((f"{path.name}:{name}", command, health))
    return found


def test_valkey_services_are_found() -> None:
    names = [where for where, _command, _health in _valkey_commands()]
    assert "docker-compose.yml:redis" in names


def test_no_valkey_command_or_health_check_carries_the_credential() -> None:
    carried = [
        (where, part)
        for where, command, health in _valkey_commands()
        for part in (command, health)
        if ON_A_COMMAND_LINE.search(part)
    ]
    assert carried == []


def test_the_health_checks_pass_the_credential_in_the_environment() -> None:
    for where, _command, health in _valkey_commands():
        if "valkey-cli" in health:
            assert "REDISCLI_AUTH=" in health, where


def test_the_standalone_valkey_starts_through_its_credential_entrypoint() -> None:
    assert ROOT is not None
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    redis = compose["services"]["redis"]
    assert _text(redis["command"]).startswith("sh /usr/local/bin/freesdn-valkey-entrypoint.sh ")
    mounts = [
        m for m in redis["volumes"] if isinstance(m, dict) and m.get("source") == f"./{SCRIPT}"
    ]
    assert mounts and mounts[0]["target"] == "/usr/local/bin/freesdn-valkey-entrypoint.sh"
    assert mounts[0]["read_only"] is True
    assert "${REDIS_PASSWORD}" not in _text(redis["command"])


def test_the_entrypoint_hands_off_to_the_upstream_one_without_the_credential() -> None:
    """The upstream entrypoint drops to the valkey user; the credential is unset first
    and the file written private."""
    assert ROOT is not None
    script = (ROOT / SCRIPT).read_text(encoding="utf-8")
    assert "\r" not in script
    assert "umask 077" in script
    assert "unset REDIS_PASSWORD" in script
    last = [line for line in script.splitlines() if line.strip()][-1]
    assert last.startswith('exec /usr/local/bin/docker-entrypoint.sh valkey-server "$@"')
    assert "--include" in last
    assert script.index("unset REDIS_PASSWORD") < script.index(last)


@pytest.mark.skipif(shutil.which("sh") is None, reason="no POSIX shell here")
def test_the_entrypoint_parses() -> None:
    assert ROOT is not None
    assert subprocess.run(["sh", "-n", str(ROOT / SCRIPT)], check=False).returncode == 0
