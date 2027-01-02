# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""What an operator's second run does: the installer again, a restart, the watchdog.

These run scripts/install_config.py and scripts/selfheal.py, with a stand-in for Docker.
install.sh itself is run by scripts/tests/test_install_config.py.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = ROOT / "scripts"
COMPOSE = ROOT / "docker-compose.yml"

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not (SCRIPTS / "selfheal.py").is_file() or not COMPOSE.is_file(),
    reason="needs a POSIX host and the scripts beside backend/",
)


# ── scripts/install_config.py ────────────────────────────────────────────────


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """An installation's folder: the examples, and a ``docker`` that prints ``labels``."""
    for example in ROOT.glob(".env.*.example"):
        shutil.copyfile(example, tmp_path / example.name)
    for name in ("docker-compose.yml", "docker-compose.ha.yml", "docker-compose.vpn.yml"):
        (tmp_path / name).write_text("services: {}\n")
    (tmp_path / "labels").write_text("")
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text(f'#!/bin/sh\ncase "$1" in ps) cat "{tmp_path}/labels";; esac\n')
    docker.chmod(0o700)
    return tmp_path


def config(folder: Path, *args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "install_config.py"), *args],
        cwd=folder,
        # Nothing else of this environment: the shell's value wins over the file's.
        env={"PATH": f"{folder / 'bin'}{os.pathsep}{os.environ['PATH']}"},
        input=stdin,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def settings(folder: Path, tier: str = "pro") -> dict[str, str]:
    lines = (folder / f".env.{tier}").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))


def edit(folder: Path, tier: str = "pro", **new: str) -> None:
    path = folder / f".env.{tier}"
    kept = [line for line in path.read_text().splitlines() if line.split("=", 1)[0] not in new]
    path.write_text("\n".join([*kept, *(f"{k}={v}" for k, v in new.items())]) + "\n")
    path.chmod(0o600)


def test_the_same_domain_again_keeps_what_the_operator_changed(folder: Path) -> None:
    """E1112: a second run with --domain put ports 80 and 443, the site address and the
    allowed origins back, without a word: behind a proxy FreeSDN then took its ports."""
    first = ("--tier", "pro", "--domain", "sdn.example.net")
    assert config(folder, *first).returncode == 0
    mine = {
        "CADDY_SITE_ADDRESS": ":80",
        "EDGE_HTTP_PORT": "18080",
        "EDGE_HTTPS_PORT": "18443",
        "CORS_ORIGINS": '["https://sdn.example.net","https://other.example.net"]',
    }
    edit(folder, **mine)
    before = settings(folder)

    again = config(folder, *first)

    assert again.returncode == 0, again.stderr
    assert settings(folder) == before
    # Said by name, and never with a value.
    assert "kept CADDY_SITE_ADDRESS, EDGE_HTTP_PORT, EDGE_HTTPS_PORT, CORS_ORIGINS" in again.stdout
    assert "18443" not in again.stdout and "other.example.net" not in again.stdout


def test_a_new_domain_is_written_and_its_settings_are_named(folder: Path) -> None:
    """E1112: what a run with --domain does change was not said either."""
    assert config(folder, "--tier", "pro").returncode == 0
    edit(folder, EDGE_HTTPS_PORT="18443")
    new = ("--domain", "sdn.example.net", "--email", "a@b.example")
    result = config(folder, "--tier", "pro", *new)
    assert result.returncode == 0, result.stderr
    now = settings(folder)
    assert now["PUBLIC_BASE_URL"] == now["FRONTEND_URL"] == "https://sdn.example.net"
    assert (now["CADDY_SITE_ADDRESS"], now["EDGE_HTTPS_PORT"]) == ("sdn.example.net", "443")
    said = next(line for line in result.stdout.splitlines() if "changed for --domain" in line)
    for name in ("CADDY_SITE_ADDRESS", "EDGE_HTTPS_PORT", "PUBLIC_BASE_URL", "CADDY_ACME_EMAIL"):
        assert name in said
    assert "EDGE_HTTP_PORT" not in said  # it was 80 already
    assert "18443" not in result.stdout and "a@b.example" not in result.stdout


@pytest.mark.parametrize("by_the_installer", [False, True])
def test_a_domain_given_later_applies_although_the_agents_have_it(
    folder: Path, by_the_installer: bool
) -> None:
    """E1112: PUBLIC_BASE_URL alone, set for the agents by hand or by the installer (E1131),
    is not a file --domain was given for: it kept localhost and port 8443, and told the
    operator to give --domain."""
    assert config(folder, "--tier", "lite").returncode == 0
    if by_the_installer:
        edit(folder, "lite", CADDY_SITE_ADDRESS="sdn.example.net", EDGE_HTTPS_PORT="8443")
        assert config(folder, "--tier", "lite").returncode == 0
        assert settings(folder, "lite")["PUBLIC_BASE_URL"] == "https://sdn.example.net:8443"
    else:
        edit(folder, "lite", PUBLIC_BASE_URL="https://sdn.example.net")
    result = config(folder, "--tier", "lite", "--domain", "sdn.example.net")
    assert result.returncode == 0, result.stderr
    now = settings(folder, "lite")
    assert (now["CADDY_SITE_ADDRESS"], now["EDGE_HTTPS_PORT"]) == ("sdn.example.net", "443")
    assert now["PUBLIC_BASE_URL"] == now["FRONTEND_URL"] == "https://sdn.example.net"
    assert now["CORS_ORIGINS"] == '["https://sdn.example.net"]'
    assert "kept" not in result.stdout


def test_a_default_is_never_kept_as_a_choice(folder: Path) -> None:
    """E1112: what is on localhost was not chosen; the port beside it was."""
    first = ("--tier", "pro", "--domain", "sdn.example.net")
    assert config(folder, *first).returncode == 0
    edit(
        folder,
        CADDY_SITE_ADDRESS="localhost",
        CORS_ORIGINS='["https://localhost"]',
        PUBLIC_BASE_URL="https://localhost",
        EDGE_HTTPS_PORT="8443",
    )
    result = config(folder, *first)
    now = settings(folder)
    assert (now["CADDY_SITE_ADDRESS"], now["EDGE_HTTPS_PORT"]) == ("sdn.example.net", "8443")
    assert now["PUBLIC_BASE_URL"] == "https://sdn.example.net"
    assert now["CORS_ORIGINS"] == '["https://sdn.example.net"]'
    assert "kept EDGE_HTTPS_PORT as" in result.stdout


def test_an_email_given_later_is_taken(folder: Path) -> None:
    """--email is typed for this run: the example's placeholder must not outlive it."""
    first = ("--tier", "pro", "--domain", "sdn.example.net")
    assert config(folder, *first).returncode == 0
    result = config(folder, *first, "--email", "ops@example.net")
    assert settings(folder)["CADDY_ACME_EMAIL"] == "ops@example.net"
    assert "changed for --domain: CADDY_ACME_EMAIL" in result.stdout


@pytest.mark.parametrize(
    ("site", "port", "now", "becomes"),
    [
        ("sdn.example.net", "443", "https://localhost", "https://sdn.example.net"),
        ("sdn.example.net", "443", None, "https://sdn.example.net"),
        ("sdn.example.net", "8443", "", "https://sdn.example.net:8443"),
        ("192.0.2.10", "443", "https://localhost", "https://192.0.2.10"),
        # The operator's own address, and what names no one host.
        ("sdn.example.net", "443", "https://nms.example.org", "https://nms.example.org"),
        (":80", "443", "https://localhost", "https://localhost"),
        ("a.example.net, b.example.net", "443", "https://localhost", "https://localhost"),
        ("localhost", "443", "https://localhost", "https://localhost"),
        ("sdn.example.net", "443", "${ADDRESS:+x}", "${ADDRESS:+x}"),
    ],
)
def test_an_address_set_by_hand_reaches_the_agents(
    folder: Path, site: str, port: str, now: str | None, becomes: str
) -> None:
    """E1131: with CADDY_SITE_ADDRESS changed in the file, PUBLIC_BASE_URL stayed
    https://localhost, and an agent was told to connect to wss://localhost."""
    assert config(folder, "--tier", "pro").returncode == 0
    edit(folder, CADDY_SITE_ADDRESS=site, EDGE_HTTPS_PORT=port, PUBLIC_BASE_URL=now or "")
    if now is None:
        path = folder / ".env.pro"
        path.write_text(path.read_text().replace("PUBLIC_BASE_URL=\n", ""))
    result = config(folder, "--tier", "pro")
    assert result.returncode == 0, result.stderr
    assert settings(folder)["PUBLIC_BASE_URL"] == becomes
    assert ("set PUBLIC_BASE_URL" in result.stdout) is (becomes != now)
    assert site not in result.stdout


#: What Docker says each container was started with.
BASE = "{0}/docker-compose.yml"
VPN = BASE + ",{0}/docker-compose.vpn.yml"
HA = BASE + ",{0}/docker-compose.ha.yml"


@pytest.mark.parametrize(
    ("labels", "flags", "says"),
    [
        (VPN, (), "--overlay docker-compose.vpn.yml\n"),
        (HA, (), "again with: --ha\n"),
        # Only some containers may have been made with the overlay.
        (BASE + "\n" + VPN, (), "--overlay docker-compose.vpn.yml\n"),
        (HA, ("--ha",), ""),
        (VPN, ("--overlay", "docker-compose.vpn.yml"), ""),
        (BASE, (), ""),
        ("{0}/docker-compose.prod.yml", (), ""),
        # Moved away, as the installer says to do with an override that is not wanted.
        (BASE + ",{0}/docker-compose.override.yml", (), ""),
        ("", (), ""),
    ],
)
def test_a_run_that_would_drop_a_compose_file_stops(
    folder: Path, labels: str, flags: tuple[str, ...], says: str
) -> None:
    """E1115: an upgrade without the VPN overlay, or with --ha forgotten, took the tunnels
    or the standby out of the running stack and reported success."""
    assert config(folder, "--tier", "max").returncode == 0
    before = (folder / ".env.max").read_text()
    (folder / "labels").write_text(labels.format(folder) + "\n")
    result = config(folder, "--tier", "max", *flags, "--check-running")
    assert result.returncode == (3 if says else 0), result.stderr
    assert says in result.stderr
    assert bool(result.stderr) is bool(says)
    assert (folder / ".env.max").read_text() == before


@pytest.mark.parametrize("profile", [False, True])
def test_the_vpn_is_named_with_its_profile(folder: Path, profile: bool) -> None:
    """E1115: with the file alone the API joins a container that is never started. The
    profile may have been given in the shell of the day the VPN was started."""
    assert config(folder, "--tier", "pro").returncode == 0
    if profile:
        edit(folder, COMPOSE_PROFILES="io-worker,vpn")
    else:
        edit(folder, COMPOSE_PROFILES="io-worker,metrics")
    (folder / "labels").write_text(VPN.format(folder) + "\n")
    said = config(folder, "--tier", "pro", "--check-running").stderr
    assert ("add vpn to COMPOSE_PROFILES in .env.pro" in said) is not profile
    # The way to do without it stops the VPN's container as well, and forgets it.
    stop = "docker compose --env-file .env.pro -f docker-compose.yml -f docker-compose.vpn.yml "
    stop += "" if profile else "--profile io-worker --profile metrics --profile vpn "
    # Tailscale's own container cannot read what that one, root, left: the next start waited
    # six minutes for it and ended with an error (E1279). The words of its own log.
    log = (ROOT / "backend/tailscale-runtime/entrypoint.sh").read_text(encoding="utf-8")
    [hand_back] = re.findall(r"docker compose (run --rm .* /var/run/tailscale)\"", log)
    base = "docker compose --env-file .env.pro -f docker-compose.yml "
    assert f"    {stop}down && {base}{hand_back} && rm -f .env.pro.overlays\n" in said


def test_another_file_left_out_needs_nothing_handed_back(folder: Path) -> None:
    assert config(folder, "--tier", "max").returncode == 0
    (folder / "labels").write_text(HA.format(folder) + "\n")
    said = config(folder, "--tier", "max", "--check-running").stderr
    assert "down && rm -f .env.max.overlays\n" in said


def test_an_overlay_is_remembered_when_the_containers_are_gone(folder: Path) -> None:
    """E1115: ``start.sh --stop`` takes the containers away and with them their labels, the
    only trace of the VPN: the next start left it out and reported success."""
    assert config(folder, "--tier", "max").returncode == 0
    (folder / "scripts").mkdir()
    for name in ("selfheal.py", "install_config.py"):
        shutil.copyfile(SCRIPTS / name, folder / "scripts" / name)
    calls = folder / "calls"
    healthy = json.dumps(svc())
    (folder / "bin/docker").write_text(
        f'#!/bin/sh\necho "$*" >> "{calls}"\ncase "$*" in\n'
        f'  "ps --all --filter"*) cat "{folder}/labels" ;;\n'
        f"  *\" ps --all --format json\") echo '{healthy}' ;;\n"
        f'  *" down") : > "{folder}/labels" ;;\nesac\n'
    )

    def start(*args: str) -> tuple[int, str]:
        calls.write_text("")
        result = subprocess.run(
            [sys.executable, "scripts/selfheal.py", "--tier", "max", *args],
            cwd=folder,
            env={"PATH": f"{folder / 'bin'}{os.pathsep}{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        return result.returncode, result.stdout

    # Started by hand, as the documentation has it.
    (folder / "labels").write_text(VPN.format(folder) + "\n")
    code, said = start("--stop")
    assert code == 0, said
    assert "start it again with --overlay docker-compose.vpn.yml" in said
    # With the file, or its containers stay behind.
    (down,) = [line for line in calls.read_text().splitlines() if line.endswith(" down")]
    assert "-f docker-compose.vpn.yml" in down and "--profile vpn" in down

    code, said = start("--up")
    assert code == 3 and "--overlay docker-compose.vpn.yml" in said
    assert " up -d" not in calls.read_text()
    assert config(folder, "--tier", "max", "--check-running").returncode == 3

    # Started with a file, and taken down by hand.
    (folder / ".env.max.overlays").unlink()
    code, said = start("--up", "--overlay", "docker-compose.vpn.yml")
    assert code == 0, said
    assert "-f docker-compose.vpn.yml up -d" in calls.read_text()
    assert start("--up")[0] == 3
    # The command it prints ends with this.
    (folder / ".env.max.overlays").unlink()
    assert start("--up")[0] == 0
    assert not (folder / ".env.max.overlays").exists()


def test_a_log_is_shown_without_the_secrets_of_the_file(folder: Path) -> None:
    """E1117: a failed start shows the end of the API's log."""
    assert config(folder, "--tier", "pro").returncode == 0
    secret = "p/ss" + "w0rd@x"
    edit(folder, POSTGRES_PASSWORD=secret)
    key = settings(folder)["SECRET_KEY"]
    log = (
        "[entrypoint] Running database migrations...\n"
        f"cannot connect as {secret} with {key}\n"
        "postgresql://freesdn:p%2Fssw0rd%40x@postgres/freesdn redis://:other-one@redis:6379/0\n"
    )
    result = config(folder, "--tier", "pro", "--hide-secrets", stdin=log)
    assert result.returncode == 0, result.stderr
    assert "Running database migrations" in result.stdout and "@postgres/freesdn" in result.stdout
    for hidden in (secret, "p%2Fssw0rd%40x", key, "other-one"):
        assert hidden not in result.stdout


# ── docker-compose.yml ─────────────────


def seconds(duration: str) -> int:
    parts = re.findall(r"(\d+)([hms])", duration)
    return sum(int(number) * {"h": 3600, "m": 60, "s": 1}[unit] for number, unit in parts)


def test_a_long_migration_does_not_make_the_api_unhealthy() -> None:
    """E1117: the entrypoint migrates before the API answers. Two minutes of that made the
    API unhealthy, and ``up`` gave up with the workers and the edge down."""
    services = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]
    assert seconds(services["api"]["healthcheck"]["start_period"]) >= 1800
    # The dump that starts with the stack waits for the migrations.
    assert services["pg-backup"]["depends_on"]["api"] == {"condition": "service_healthy"}


# ── scripts/selfheal.py ──────────────────────────────────────────────────────


@pytest.fixture
def selfheal(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> ModuleType:
    monkeypatch.syspath_prepend(str(SCRIPTS))
    spec = importlib.util.spec_from_file_location("selfheal_restart", SCRIPTS / "selfheal.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    (tmp_path / ".env.pro").write_text("COMPOSE_PROJECT_NAME=freesdn-pro\n")
    monkeypatch.setattr(module, "PROJECT_DIR", tmp_path)
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)
    return module


def svc(**row: Any) -> dict[str, Any]:
    return {"Service": "api", "Name": "x-api-1", "State": "running", "Health": "healthy", **row}


class Docker:
    """Answers scripts/selfheal.py's ``docker`` calls and keeps them."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.rows = [svc()]
        self.restarts = 0
        self.answers: dict[str, tuple[int, str]] = {"config --images": (0, "a:1\nb:1\n")}

    def __call__(self, cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
        line = " ".join(cmd)
        self.calls.append(line)
        code, out = next((a for k, a in self.answers.items() if k in line), (0, ""))
        if " ps --all" in line:
            out = "\n".join(json.dumps(row) for row in self.rows)
        elif "{{.RestartCount}}" in line:
            out = f"{self.restarts}|false"
        return subprocess.CompletedProcess(cmd, code, out, "")

    def did(self, word: str) -> list[str]:
        return [c for c in self.calls if re.search(rf"\.yml {word}\b", c)]


@pytest.fixture
def docker(selfheal: ModuleType, monkeypatch: pytest.MonkeyPatch) -> Docker:
    fake = Docker()
    monkeypatch.setattr(selfheal, "run", fake)
    monkeypatch.setattr(selfheal.shutil, "disk_usage", lambda _p: SimpleNamespace(free=1 << 40))
    if hasattr(selfheal, "left_out"):
        monkeypatch.setattr(selfheal, "left_out", lambda *_args: "")
    return fake


def main(selfheal: ModuleType, monkeypatch: pytest.MonkeyPatch, *args: str) -> int:
    monkeypatch.setattr(sys, "argv", ["selfheal.py", *args])
    return int(selfheal.main())


def stack(docker: Docker) -> SimpleNamespace:
    """What selfheal.py's Target does for a cycle of the watchdog."""
    compose = ["docker", "compose", "-f", "docker-compose.yml"]
    return SimpleNamespace(compose=lambda args, **_options: docker([*compose, *args]))


@pytest.mark.parametrize("fault", ["disk", "configuration", "image", "overlay"])
def test_a_restart_that_cannot_come_up_again_stops_nothing(
    selfheal: ModuleType, docker: Docker, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    """E1113: --restart stopped the stack first. With the disk full, or a build that failed,
    FreeSDN stayed down."""
    if fault == "disk":
        monkeypatch.setattr(selfheal.shutil, "disk_usage", lambda _p: SimpleNamespace(free=1))
    elif fault == "configuration":
        docker.answers = {"config --images": (1, "")}
    elif fault == "image":
        docker.answers["image inspect b:1"] = (1, "")
    else:
        monkeypatch.setattr(selfheal, "left_out", lambda *_args: "one more file", raising=False)
    assert main(selfheal, monkeypatch, "--tier", "pro", "--restart") != 0
    assert docker.did("down") == []


def test_a_restart_uses_the_installed_images(
    selfheal: ModuleType, docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1113: it built every image anew, without the installer's refresh key."""
    assert main(selfheal, monkeypatch, "--tier", "pro", "--restart") == 0
    (down,), (up,) = docker.did("down"), docker.did("up")
    assert docker.calls.index(down) < docker.calls.index(up)
    assert up.endswith(" up -d")


def test_the_watchdog_leaves_a_service_that_starts_alone(
    selfheal: ModuleType, docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1114: an API in the middle of an upgrade's migrations was restarted every cycle, so
    each began again, and after five it was given up."""
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(selfheal.time, "time", lambda: clock.now)
    target = stack(docker)
    state: dict[str, Any] = {}
    docker.rows = [svc(Health="starting")]
    for _ in range(60):  # half an hour
        selfheal.heal_cycle(target, state)
        clock.now += 30
    assert docker.did("restart") == []
    # One that starts for ever is found.
    for _ in range(60):
        selfheal.heal_cycle(target, state)
        clock.now += 30
    assert docker.did("restart") == ["docker compose -f docker-compose.yml restart api"]


def test_the_watchdog_still_finds_a_crash_loop_and_gives_up_in_the_end(
    selfheal: ModuleType, docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1114: a container Docker keeps restarting is "starting" each time; and restarts that
    are minutes apart still count towards giving up."""
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(selfheal.time, "time", lambda: clock.now)
    target = stack(docker)
    state: dict[str, Any] = {}
    docker.rows = [svc(Health="starting")]
    docker.restarts = selfheal.CRASH_LOOP_THRESHOLD
    for number in range(1, 9):
        selfheal.heal_cycle(target, state)
        clock.now += 400
        assert len(docker.did("restart")) == min(number, selfheal.CRASH_LOOP_THRESHOLD)
    assert state["api"].quarantined


def test_the_watchdog_leaves_what_waits_for_the_api_alone(
    selfheal: ModuleType, docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1114: during an upgrade's migrations the workers, the edge and the backup are only
    created. The watchdog's first cycle started them all, beside the migrations."""
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(selfheal.time, "time", lambda: clock.now)
    target = stack(docker)
    state: dict[str, Any] = {}
    waiting = [
        svc(Service=name, Name=f"x-{name}-1", State="created", Health="")
        for name in ("worker", "edge", "pg-backup")
    ]

    def cycles(number: int) -> list[str]:
        for _ in range(number):
            selfheal.heal_cycle(target, state)
            clock.now += 30
        return [call.rsplit(" ", 1)[1] for call in docker.did("restart")]

    docker.rows = waiting  # Compose has not started the first one yet.
    assert cycles(1) == []
    docker.rows = [svc(Health="starting"), *waiting]
    assert cycles(40) == []
    # Nobody starts them, as when `up` was stopped or a port is taken: that is a fault.
    docker.rows = [svc(), *waiting]
    assert cycles(1) == ["worker", "edge", "pg-backup"]


def test_the_watchdog_waits_longer_than_any_start_period(selfheal: ModuleType) -> None:
    for name in ("docker-compose.yml", "docker-compose.ha.yml"):
        services = yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))["services"]
        for service in services.values():
            period = (service.get("healthcheck") or {}).get("start_period", "0s")
            assert seconds(period) + 120 < selfheal.STARTING_LIMIT


@pytest.mark.parametrize(
    ("status", "passes"),
    [
        ("freesdn_pg_backup_enabled 0\n", True),
        ("freesdn_pg_backup_enabled 1\n", False),
        ("freesdn_pg_backup_enabled 0\npg_backup.last_success\n", False),
    ],
)
def test_backups_without_a_key_are_a_warning(
    selfheal: ModuleType,
    docker: Docker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    status: str,
    passes: bool,
) -> None:
    """E1120: pg-backup without a key is unhealthy on purpose, so ``start.sh --check`` never
    passed on a new installation, and the watchdog restarted it until it gave up. Backups
    that worked and have stopped are no such case."""
    monkeypatch.setattr(selfheal, "MAX_HEALTH_RETRIES", 1)
    docker.rows = [svc(), svc(Service="pg-backup", Name="x-pg-backup-1", Health="unhealthy")]
    docker.answers["exec x-pg-backup-1"] = (0, status)
    assert (main(selfheal, monkeypatch, "--tier", "pro", "--check") == 0) is passes
    assert ("Database backups are OFF" in capsys.readouterr().out) is passes


def test_backups_that_stopped_are_told_once(
    selfheal: ModuleType, docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1120: with an expired key pg-backup says "enabled 0" as well: nobody was told. A
    restart does not help, so there is none."""
    told: list[str] = []
    monkeypatch.setattr(selfheal, "escalate", lambda event, *_args: told.append(event))
    target = stack(docker)
    state: dict[str, Any] = {}
    working = [svc(Service="pg-backup", Name="x-pg-backup-1")]
    stopped = [svc(Service="pg-backup", Name="x-pg-backup-1", Health="unhealthy")]
    docker.answers["exec x-pg-backup-1"] = (
        0,
        "freesdn_pg_backup_enabled 0\npg_backup.last_success\n",
    )
    for docker.rows in (stopped, stopped, stopped):
        selfheal.heal_cycle(target, state)
    assert told == ["backups-stopped"]
    for docker.rows in (working, stopped):  # and again, once it had worked in between
        selfheal.heal_cycle(target, state)
    assert told == ["backups-stopped"] * 2
    assert docker.did("restart") == []


def test_a_long_start_says_what_it_waits_for(
    selfheal: ModuleType,
    docker: Docker,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """E1117: ``up`` waits for the migrations, up to an hour, and nothing was printed."""
    monkeypatch.setattr(selfheal, "UP_NOTE_INTERVAL", 0.05, raising=False)
    healthy = threading.Event()
    docker.rows = [svc(Health="starting"), svc(Service="edge", State="created", Health="")]

    def run(cmd: list[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
        if cmd[-2:] == ["up", "-d"]:
            healthy.wait(1)
            docker.rows = [svc()]
        return docker(cmd, timeout)

    monkeypatch.setattr(selfheal, "run", run)
    assert main(selfheal, monkeypatch, "--tier", "pro", "--up") == 0
    assert "still waiting for api\n" in re.sub(r"\x1b\[\d+m", "", capsys.readouterr().out)


@pytest.mark.parametrize(
    ("name", "removed"),
    [("/aa2250a3f4b6_freesdn-pro-api-1", True), ("/freesdn-pro-api-1", False)],
)
def test_a_start_after_one_that_was_broken_off(
    selfheal: ModuleType,
    docker: Docker,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    removed: bool,
) -> None:
    """E1852: the new container of a start that was broken off, never started, is under a
    temporary name. The next start ended on it, or left its service down."""
    docker.answers |= {"--status created": (0, "c1\n"), "{{.Name}}": (0, name + "\n")}
    assert main(selfheal, monkeypatch, "--tier", "pro", "--up") == 0
    (up,) = docker.did("up")
    assert ("docker rm c1" in docker.calls[: docker.calls.index(up)]) is removed


def test_the_only_environment_file_is_the_one_meant(
    selfheal: ModuleType, docker: Docker, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """E1121: ``start.sh`` alone answered "No tier selected" on every installation made by
    install.sh. With two files it does not guess: that would be another stack."""
    assert main(selfheal, monkeypatch, "--up") == 0
    assert docker.did("up") == ["docker compose --env-file .env.pro -f docker-compose.yml up -d"]
    (tmp_path / ".env").write_text("")
    with pytest.raises(SystemExit):
        main(selfheal, monkeypatch, "--up")
    assert len(docker.did("up")) == 1


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize(
    ("given", "passed"),
    [
        ([], "--up"),
        (["--tier", "pro"], "--up --tier pro"),
        (["--status"], "--status"),
        (["--tier", "pro", "--restart"], "--tier pro --restart"),
    ],
)
def test_start_starts(tmp_path: Path, given: list[str], passed: str) -> None:
    """E1121: "Start with self-healing" only showed the status."""
    python = tmp_path / "python3"
    python.write_text('#!/bin/sh\necho "$@"\n')
    python.chmod(0o700)
    result = subprocess.run(
        ["bash", str(SCRIPTS / "start.sh"), *given],
        env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert result.stdout.strip() == f"scripts/selfheal.py {passed}"


# ── observability/prometheus/alerts.yml ──────────────────────────────────────


def test_an_outage_of_one_database_names_that_database() -> None:
    """E1119: both exporters send ``pg_up``. With only the log database down, the critical
    "Postgres is down. The API will fail" went out as well."""
    text = (ROOT / "observability/prometheus/alerts.yml").read_text(encoding="utf-8")
    rules = {r.get("alert"): r for g in yaml.safe_load(text)["groups"] for r in g["rules"]}
    down = {
        name: {"job": name, "instance": f"{name}-exporter:9187"} for name in ("postgres", "logdb")
    }

    def fires(alert: str, series: dict[str, str]) -> bool:
        selector = re.fullmatch(r"pg_up(?:\{(.*)\})? == 0", rules[alert]["expr"])
        assert selector, rules[alert]["expr"]
        parts = re.findall(r'(\w+)(=~?)"([^"]*)"', selector[1] or "")
        return all(
            re.fullmatch(want if how == "=~" else re.escape(want), series[label])
            for label, how, want in parts
        )

    assert [n for n in down if fires("FreeSDNPostgresDown", down[n])] == ["postgres"]
    assert [n for n in down if fires("FreeSDNLogDBDown", down[n])] == ["logdb"]


# ── docker-compose.yml ───────────────────────────────────────────────────────


def _services() -> dict[str, Any]:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]


def test_services_with_one_image_build_the_same_thing() -> None:
    """The installer builds each image once, for one of its services (E1613)."""
    builds: dict[str, list[tuple[str, Any]]] = {}
    for name, service in _services().items():
        if service.get("build"):
            builds.setdefault(service.get("image") or name, []).append((name, service["build"]))
    shared = {image: them for image, them in builds.items() if len(them) > 1}
    assert shared
    for image, them in shared.items():
        assert all(build == them[0][1] for _, build in them), (image, [name for name, _ in them])


@pytest.mark.parametrize("tier", ["lite", "pro", "max"])
def test_the_api_starts_with_the_databases_its_tier_names(tier: str) -> None:
    """On Max the log database is reached through its own pooler. ``up --wait api``, as the
    restore page says, did not start that one: the API could not find it and failed."""
    lines = (ROOT / f".env.{tier}.example").read_text(encoding="utf-8").splitlines()
    said = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
    hosts = {said.get("DB_HOST", "postgres"), said.get("LOGDB_HOST", "logdb")}
    assert hosts <= set(_services()["api"]["depends_on"])
