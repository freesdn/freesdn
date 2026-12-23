# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The VPN container may run a WireGuard file with ``AllowedIPs = 0.0.0.0/0``.

wg-quick sets ``net.ipv4.conf.all.src_valid_mark`` for such a file. ``/proc/sys`` is
read-only in a container, so wg-quick stopped there and took the tunnel down again (E650):
the file most routers export for one user never connected. When Docker has set it already,
wg-quick leaves it alone.
"""

from __future__ import annotations

import pathlib

import pytest

yaml = pytest.importorskip("yaml")

_KEY = "net.ipv4.conf.all.src_valid_mark"
_ROOT = next(
    (p for p in pathlib.Path(__file__).resolve().parents if (p / "docker-compose.yml").is_file()),
    None,
)

pytestmark = pytest.mark.skipif(
    _ROOT is None, reason="docker-compose.yml is not in this checkout (backend-only mount)"
)


def _services() -> dict[str, dict[str, dict]]:
    """The services of each compose file next to docker-compose.yml, by file name."""
    assert _ROOT is not None
    return {
        path.name: (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("services") or {}
        for path in sorted(_ROOT.glob("docker-compose*.yml"))
    }


def _sysctls(service: dict) -> dict[str, str]:
    """Compose takes a mapping or a list of ``key=value``."""
    given = service.get("sysctls") or {}
    if isinstance(given, list):
        given = dict(entry.partition("=")[::2] for entry in given)
    return {key: str(value) for key, value in given.items()}


def _runs_the_tunnels(service: dict) -> bool:
    return "vpn-sidecar-entrypoint.sh" in str(service.get("entrypoint") or "")


def test_every_vpn_container_may_send_all_traffic_through_a_tunnel() -> None:
    """E650."""
    found = {
        (name, service): _sysctls(definition).get(_KEY)
        for name, services in _services().items()
        for service, definition in services.items()
        if _runs_the_tunnels(definition or {})
    }
    assert ("docker-compose.yml", "vpn") in found
    assert set(found.values()) == {"1"}, found


def test_no_overlay_takes_it_back() -> None:
    """E650: Compose merges the sysctls of two files by name, and the later file wins."""
    files = _services()
    tunnels = {
        s for services in files.values() for s, d in services.items() if _runs_the_tunnels(d or {})
    }
    for name, services in files.items():
        for service in tunnels & set(services):
            assert _sysctls(services[service] or {}).get(_KEY, "1") == "1", (name, service)
