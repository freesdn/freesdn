"""Run the shipped installer while replacing Docker, never a customer stack."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX installer")


@pytest.fixture
def installation(tmp_path):
    (tmp_path / "scripts").mkdir()
    for relative in (
        "install.sh",
        "scripts/install_config.py",
        "scripts/env_value.py",
        ".env.lite.example",
        ".env.pro.example",
        ".env.max.example",
        ".env.dev.example",
    ):
        # Public release normalizes line endings; model that on Windows checkouts.
        (tmp_path / relative).write_text((ROOT / relative).read_text())
    # The memory of the machine that runs the tests decides nothing.
    memory = tmp_path / "meminfo"
    memory.write_text("MemTotal: 32000000 kB\nMemAvailable:   30000000 kB\n")
    helper = tmp_path / "scripts/install_config.py"
    asked = 'Path("/proc/meminfo")'
    assert helper.read_text().count(asked) == 1
    helper.write_text(helper.read_text().replace(asked, f'Path("{memory}")'))
    binary = tmp_path / "bin"
    binary.mkdir()
    docker = binary / "docker"
    docker.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_CALLS"\n')
    docker.chmod(0o700)
    (binary / "sync").write_text("#!/bin/sh\n")
    (binary / "sync").chmod(0o700)
    return tmp_path


#: Settings the installer reads as Compose does, the shell's value first: a test
#: runner's own environment must not decide them.
_SHELL_SETTINGS = (
    "DB_HOST",
    "DB_PORT",
    "RUN_DB_NAME",
    "RESULT_DB_NAME",
    "POSTGRES_MAX_CONNECTIONS",
    "WEB_CONCURRENCY",
    "DB_POOL_SIZE",
    "DB_MAX_OVERFLOW",
    "RUN_DB_RESERVED",
    "RUN_DB_MAX_OVERFLOW",
    "CELERY_CONCURRENCY",
    "CELERY_IO_CONCURRENCY",
    "POOL_HOST",
    "API_WORKERS",
    "ADAPTER_READ_ONLY",
    "A",
    "B",
)


def run(root, *args, shell=None):
    return subprocess.run(
        [
            shutil.which("bash"),
            "-c",
            'umask 000; exec bash install.sh --skip-prereqs --no-start "$@"',
            "installer",
            *args,
        ],
        cwd=root,
        env={
            **{k: v for k, v in os.environ.items() if k not in _SHELL_SETTINGS},
            "PATH": str(root / "bin") + os.pathsep + os.environ["PATH"],
            "DOCKER_CALLS": str(root / "docker-calls"),
            **(shell or {}),
        },
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )


def values(path):
    return dict(
        line.split("=", 1)
        for line in path.read_text().splitlines()
        if "=" in line and not line.startswith("#")
    )


@pytest.mark.parametrize("tier", ["lite", "pro", "max", "dev"])
def test_new_installation_secrets_are_private_even_with_open_umask(installation, tier):
    result = run(installation, *(["--dev"] if tier == "dev" else ["--tier", tier]))
    assert result.returncode == 0, result.stderr
    path = installation / (".env." + tier)
    assert path.stat().st_mode & 0o777 == 0o600
    env = values(path)
    secret_names = (
        "SECRET_KEY",
        "ENCRYPTION_SALT",
        "POSTGRES_PASSWORD",
        "LOGDB_PASSWORD",
        "REDIS_PASSWORD",
    )
    assert len({env[key] for key in secret_names}) == len(secret_names)
    for name in secret_names:
        assert "__CHANGE_ME__" not in env[name]
        assert len(env[name]) >= 32
        assert env[name] not in result.stdout + result.stderr
    template = values(installation / (".env." + tier + ".example"))
    if "BACKUP_GPG_RECIPIENT" in template:
        assert env["BACKUP_GPG_RECIPIENT"] == template["BACKUP_GPG_RECIPIENT"]
    assert " build" in (installation / "docker-calls").read_text()


@pytest.mark.parametrize(
    ("said", "built"),
    [
        (
            '{"services": {"worker": {"build": {}, "image": "backend:local"}, "api": {"build": '
            '{}, "image": "backend:local"}, "own": {"build": {}}, "bought": {"image": "x:1"}}}',
            " api own",
        ),
        ("", ""),
        ('{"services": []}', ""),
    ],
    ids=["one of each image", "an old Compose", "an answer that says nothing"],
)
def test_each_image_is_built_once(installation, said, built):
    """E1613: Compose writes the service's name into the image it builds. Of several services
    with one image the last one changed it, so a second run with nothing new made all their
    containers anew. Nothing to read: all are built, as before."""
    (installation / "said").write_text(said)
    docker = installation / "bin" / "docker"
    docker.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_CALLS"\n'
        f'case "$*" in *"config --format json") cat "{installation}/said";; esac\n'
    )
    result = run(installation)
    assert result.returncode == 0, result.stderr
    calls = (installation / "docker-calls").read_text().splitlines()
    [build] = [line for line in calls if " build " in line]
    assert build.endswith("FREESDN_OS_REFRESH=unversioned" + built)


@pytest.mark.parametrize(
    ("said", "builds"),
    [
        (
            '{"services": {"api": {"build": {}}, "edge": {"build": {}}, "db": {"build": {}}}}',
            ["api", "db", "edge"],
        ),
        ("", ["unversioned"]),
    ],
    ids=["one by one", "an old Compose"],
)
def test_with_little_memory_one_image_is_built_after_another(installation, said, builds):
    """E1782: an update on Pro with 8 GB built ten images at once beside the running FreeSDN;
    Linux ran out of memory and killed processes of it."""
    (installation / "meminfo").write_text("MemTotal: 8000000 kB\nMemAvailable: 3500000 kB\n")
    (installation / "said").write_text(said)
    (installation / "bin" / "docker").write_text(
        '#!/bin/sh\nprintf "%s limit=%s\\n" "$*" "$COMPOSE_PARALLEL_LIMIT" >> "$DOCKER_CALLS"\n'
        f'case "$*" in *"config --format json") cat "{installation}/said";; esac\n'
    )
    result = run(installation)
    assert result.returncode == 0, result.stderr
    assert "3417 MB of memory is free" in result.stdout and "after another" in result.stdout
    calls = (installation / "docker-calls").read_text().splitlines()
    calls = [line.split(" limit=") for line in calls if " build " in line]
    assert [line.split()[-1].split("=")[-1] for line, _ in calls] == builds
    assert {limit for _, limit in calls} == ({"1"} if not said else {""})
    assert "GOFLAGS" not in str(calls)


def test_after_a_power_cut_in_a_build_nothing_comes_from_the_cache(installation):
    """E1827: the files of the image that was just built were empty after it, and the next
    install.sh took them from Docker's cache. The API ended at once, with an empty log."""
    boot, script = installation / "boot_id", installation / "install.sh"
    of_linux = "/proc/sys/kernel/random/boot_id"
    script.write_text(script.read_text().replace(of_linux, str(boot)))
    docker, note = installation / "bin/docker", installation / ".env.pro.building"
    works = docker.read_text()
    breaks = works + 'case "$*" in *" build "*) exit 7;; esac\n'

    def builds():
        calls = (installation / "docker-calls").read_text().splitlines()
        (installation / "docker-calls").unlink()
        return [("--no-cache" in line) for line in calls if " build " in line]

    boot.write_text("first run\n")
    docker.write_text(breaks)
    assert run(installation, "--tier", "pro").returncode == 7
    assert builds() == [False]
    # Broken off by hand on a machine that stayed on: what Docker kept is whole.
    assert run(installation, "--tier", "pro").returncode == 7
    assert builds() == [False]
    # Restarted since; and a build from the start that breaks off too is not the last one.
    boot.write_text("second run\n")
    for _ in range(2):
        result = run(installation, "--tier", "pro")
        assert result.returncode == 7 and "built from the start" in result.stdout
        assert builds() == [True] and note.read_text() == "first run\n"
    docker.write_text(works)
    assert run(installation, "--tier", "pro").returncode == 0
    assert builds() == [True] and not note.exists()
    assert run(installation, "--tier", "pro").returncode == 0
    assert builds() == [False] and not note.exists()
    # Not known to be on the disk: the note stays, for the case that the power goes now.
    (installation / "bin/sync").write_text("#!/bin/sh\nexit 1\n")
    assert run(installation, "--tier", "pro").returncode == 0
    assert builds() == [False] and note.read_text() == "second run\n"


def test_a_power_cut_in_the_build_of_another_tier_counts_too(installation):
    """E1832: Lite and Pro build the same images from one cache, and only the note of the
    same env file was looked at."""
    boot, script = installation / "boot_id", installation / "install.sh"
    script.write_text(script.read_text().replace("/proc/sys/kernel/random/boot_id", str(boot)))
    docker, note = installation / "bin/docker", installation / ".env.lite.building"
    works, calls = docker.read_text(), installation / "docker-calls"

    def built(tier, code=0):
        calls.unlink(missing_ok=True)
        result = run(installation, "--tier", tier)
        assert result.returncode == code, result.stdout + result.stderr
        lines = [line for line in calls.read_text().splitlines() if " build " in line]
        assert len(lines) == 1 and ("--no-cache" in lines[0]) == ("the start" in result.stdout)
        return "from the start" if "--no-cache" in lines[0] else "from the cache"

    boot.write_text("first run\n")
    docker.write_text(works + 'case "$*" in *" build "*) exit 7;; esac\n')
    assert built("lite", 7) == "from the cache"
    boot.write_text("second run\n")
    assert built("pro", 7) == "from the start"
    assert (installation / ".env.pro.building").read_text() == "second run\n"
    docker.write_text(works)
    assert built("pro") == "from the start"
    # Pro is whole now; what only Lite builds is not known to be.
    assert [p.name for p in installation.glob(".env*.building")] == [note.name]
    assert built("pro") == "from the cache"
    assert built("lite") == "from the start"
    assert built("lite") == "from the cache"
    assert not list(installation.glob(".env*.building"))


def test_a_network_drive_that_does_not_answer_holds_no_installer_up(installation):
    """E1831: no signal ends a sync that hangs there, so ``timeout`` waited for it too."""
    script, note = installation / "install.sh", installation / ".env.pro.building"
    text = script.read_text()
    script.write_text(text.replace("{1..1500}", "{1..9}").replace("timeout 300", "timeout 2"))
    hangs = "#!/bin/sh\n[ $# = 0 ] || exit 0\ntrap '' TERM\nsleep 40\n"
    (installation / "bin/sync").write_text(hangs)
    started = time.monotonic()
    result = run(installation, "--tier", "pro")
    assert result.returncode == 0 and "Images built" in result.stdout
    assert time.monotonic() - started < 30 and note.exists()


def test_with_very_little_memory_go_builds_with_one_compiler(installation):
    """E1782: beside a running Lite on 4 GB less than 2 GB is free; the backend image took 1.8."""
    (installation / "meminfo").write_text("MemAvailable: 1800000 kB\n")
    result = run(installation)
    assert result.returncode == 0, result.stderr
    assert "one compiler at a time" in result.stdout
    assert "--build-arg GOFLAGS=-p=1" in (installation / "docker-calls").read_text()
    files = [ROOT / "backend/Dockerfile", ROOT / "frontend/Dockerfile"]
    files += sorted((ROOT / "docker").glob("Dockerfile.*"))
    building = [
        (path.name, stage) for path in files
        for stage in re.split(r"^FROM ", path.read_text(encoding="utf-8"), flags=re.M)
        if re.search(r"\bgo (build|test) ", stage)
    ]
    assert len(building) >= 10
    for name, stage in building:  # Docker gives the value only to a stage that asks, before its use
        assert "\nARG GOFLAGS\n" in stage.split("go build ")[0], name


def test_a_target_search_that_is_gone_stops_the_installer_before_the_build(installation):
    """E1782: our Prometheus is built without the searches of clouds; one of them in its file
    would leave it down after the update."""
    own = installation / "own.yml"
    own.write_text(
        "scrape_configs:\n  - job_name: pods\n    kubernetes_sd_configs: [{role: pod}]\n"
        "  - job_name: hosts\n    dns_sd_configs: [{names: [a.example]}]\n"
        "  - {job_name: vms, 'ec2_sd_configs': []}\n  # consul_sd_configs: []\n"
    )
    volumes = [
        {"type": "bind", "source": str(own), "target": "/etc/prometheus/prometheus.yml"},
        {"type": "volume", "source": "prometheus_data", "target": "/prometheus"},
    ]
    build = {"context": "docker", "dockerfile": "Dockerfile.prometheus"}
    service = {"build": build, "volumes": volumes}
    (installation / "said").write_text(json.dumps({"services": {"prometheus": service}}))
    (installation / "bin" / "docker").write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_CALLS"\n'
        f'case "$*" in *"config --format json") cat "{installation}/said";; esac\n'
    )
    result = run(installation)
    assert result.returncode == 3
    assert "ec2_sd_configs, kubernetes_sd_configs, which" in result.stderr + result.stdout
    assert "Nothing was built or restarted" in result.stderr + result.stdout
    calls = (installation / "docker-calls").read_text()
    assert " build " not in calls and " up " not in calls

    own.write_text("scrape_configs:\n  - job_name: hosts\n    file_sd_configs: []\n")
    assert run(installation).returncode == 0


def test_which_prometheus_file_is_looked_at(tmp_path, monkeypatch, capsys):
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from install_config import PROMETHEUS_FINDS_BY, removed_target_searches
    finally:
        sys.path.pop(0)

    gone = "scrape_configs:\n- azure_sd_configs: []\n"
    shipped = tmp_path / "docker/prometheus/prometheus.yml"
    shipped.parent.mkdir(parents=True)
    shipped.write_text(gone)
    # An old Compose gives no JSON. A tier without Prometheus, or an image of another maker,
    # does not read the file.
    assert "azure_sd_configs" in removed_target_searches("", tmp_path)[0]
    assert removed_target_searches('{"services": {"api": {}}}', tmp_path) == []
    other = {"services": {"prometheus": {"image": "prom/prometheus"}}}
    assert removed_target_searches(json.dumps(other), tmp_path) == []
    # A configuration in another place, by the option of the command; a whole folder.
    (tmp_path / "mine").mkdir()
    (tmp_path / "mine/prom.yml").write_text(gone)
    service = {
        "build": {"dockerfile": "/srv/docker/Dockerfile.prometheus"},
        "command": ["--config.file=/cfg/prom.yml", "--web.enable-lifecycle"],
        "volumes": [{"type": "volume", "source": "prometheus_data", "target": "/prometheus"}],
    }
    config = {"services": {"prometheus": service}}
    assert removed_target_searches(json.dumps(config), tmp_path) == []
    for source, target in (("mine/prom.yml", "/cfg/prom.yml"), ("mine", "/cfg")):
        bind = {"type": "bind", "source": str(tmp_path / source), "target": target}
        service["volumes"] = [bind]
        [said] = removed_target_searches(json.dumps(config), tmp_path)
        assert "prom.yml finds targets with azure_sd_configs" in said
        assert said.endswith("out of the folder.") is (source == "mine")
    # The option and its path as two words, also behind the program itself (E1789).
    two = ["--web.enable-lifecycle", "--config.file", "/cfg/prom.yml"]
    for words in ({"command": two}, {"command": None, "entrypoint": ["/bin/prometheus", *two]}):
        config["services"]["prometheus"] = {**service, **words}
        assert len(removed_target_searches(json.dumps(config), tmp_path)) == 1
    config["services"]["prometheus"] = {**service, "command": ["--config.file"]}
    assert removed_target_searches(json.dumps(config), tmp_path) == []
    # A file this user may not read does not end the installer, and is not passed in silence.
    def refused(self, **_):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "is_dir", refused)
    monkeypatch.setattr(Path, "read_text", refused)
    assert removed_target_searches("", tmp_path) == []
    assert "prometheus.yml cannot be read by this user" in capsys.readouterr().err
    monkeypatch.undo()
    # The files of the release pass, and the list is the one the image is built with.
    assert removed_target_searches("", ROOT) == []
    tags = re.search(r"-tags=(\S+)", (ROOT / "docker/Dockerfile.prometheus").read_text())[1]
    added = {tag[7:-3] for tag in tags.split(",") if tag.startswith("enable_")}
    assert "remove_all_sd" in tags and PROMETHEUS_FINDS_BY == {"static", "file", "http"} | added


def test_a_build_that_fails_ends_the_installer_at_that_image(installation):
    (installation / "meminfo").write_text("MemAvailable: 3500000 kB\n")
    (installation / "bin" / "docker").write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_CALLS"\ncase "$*" in *"config --format json")'
        ' echo \'{"services": {"api": {"build": {}}, "edge": {"build": {}}}}\';;'
        ' *" build "*api) exit 17;; esac\n'
    )
    result = run(installation)
    assert result.returncode == 17 and "Images built" not in result.stdout
    assert " edge" not in (installation / "docker-calls").read_text()


def test_what_is_short_for_a_build_is_said():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from install_config import free_memory_mb, room_to_build
    finally:
        sys.path.pop(0)

    assert free_memory_mb("MemFree: 1 kB\nMemAvailable:  2048000 kB\n") == 2000
    assert free_memory_mb("no such line") is None
    assert room_to_build("pro", None, None) == room_to_build("pro", 10_000, 25) == []
    [disk] = room_to_build("pro", 20_000, 9)
    assert disk.startswith("9 GB is free") and "25 GB" in disk
    assert room_to_build("lite", 20_000, 21) == []


def test_build_refreshes_os_packages_once_per_version(installation):
    # Without a version the key is constant, so a rerun stays cached.
    assert run(installation).returncode == 0
    calls = (installation / "docker-calls").read_text()
    assert "build --pull --build-arg FREESDN_OS_REFRESH=unversioned" in calls
    (installation / "backend").mkdir()
    (installation / "backend" / "pyproject.toml").write_text(
        '[tool.poetry]\nname = "freesdn-backend"\nversion = "27.1.0"\n\n'
        '[tool.poetry.dependencies]\nversion = "not this one"\n'
    )
    (installation / "docker-calls").unlink()
    assert run(installation).returncode == 0
    calls = (installation / "docker-calls").read_text()
    assert "build --pull --build-arg FREESDN_OS_REFRESH=27.1.0" in calls


@pytest.mark.parametrize("flags", [("--tier", "pro"), ("--tier", "max", "--ha"), ("--dev",)])
def test_the_override_file_is_used_last_and_named(installation, flags):
    """E566: with -f Compose no longer reads this file by itself, so the volumes and
    settings the documentation has operators write in it never reached a container."""
    (installation / "docker-compose.override.yml").write_text("services: {}\n")
    result = run(installation, *flags)
    assert result.returncode == 0, result.stderr
    calls = (installation / "docker-calls").read_text().splitlines()
    build = next(line for line in calls if " build " in line)
    files = [word for word in build.split() if word.endswith(".yml")]
    assert files[0] == "docker-compose.yml"
    assert files[-1] == "docker-compose.override.yml"
    assert result.stdout.count("docker-compose.override.yml is used") == 1


def selfheal_module(monkeypatch):
    """scripts/selfheal.py, which start.sh and start.ps1 run."""
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    source = ROOT / "scripts/selfheal.py"
    spec = importlib.util.spec_from_file_location("selfheal_under_test", source)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("override", [True, False])
@pytest.mark.parametrize("flags", [("--tier", "pro"), ("--tier", "max", "--ha"), ("--dev",)])
def test_a_restart_uses_the_files_of_the_installer(installation, monkeypatch, flags, override):
    """E566: ``start.sh --restart`` named its files without the override, so it made the
    containers again without the volumes the installer had just given them."""
    if override:
        (installation / "docker-compose.override.yml").write_text("services: {}\n")
    assert run(installation, *flags).returncode == 0
    calls = (installation / "docker-calls").read_text().splitlines()
    installed = next(line for line in calls if " build " in line).partition(" build ")[0]

    selfheal = selfheal_module(monkeypatch)
    monkeypatch.setattr(selfheal, "PROJECT_DIR", installation)
    commands = []
    monkeypatch.setattr(selfheal, "run", lambda cmd, timeout=60: commands.append(cmd))
    chosen = argparse.Namespace(
        tier=None if "--dev" in flags else flags[1],
        dev="--dev" in flags,
        ha="--ha" in flags,
        overlay=[],
        env_file=None,
        project=None,
    )
    selfheal.resolve_target(chosen).compose(["up", "-d"])
    assert commands == [["docker", *installed.split(), "up", "-d"]]
    assert ("docker-compose.override.yml" in commands[0]) is override


@pytest.mark.parametrize("development", [True, False])
@pytest.mark.parametrize("override", [True, False])
def test_the_reset_uses_the_files_of_this_folder(installation, override, development):
    """Without -f Docker Compose takes the files of an exported COMPOSE_FILE: the reset then
    stopped another stack, and started that one again in place of this. E1124: it also
    removed two volumes no stack has, and waited for ever for a container of that name. It
    removes every volume now, so only of the development stack."""
    script = installation / "scripts/reset-dev.sh"
    script.write_text((ROOT / "scripts/reset-dev.sh").read_text())
    if development:
        shutil.copyfile(installation / ".env.dev.example", installation / ".env.dev")
    (installation / ".env").write_text("COMPOSE_PROJECT_NAME=freesdn-pro\n")
    docker = installation / "bin/docker"
    docker.write_text(docker.read_text() + 'echo "project:$COMPOSE_PROJECT_NAME"\n')
    if override:
        (installation / "docker-compose.override.yml").write_text("services: {}\n")
    # It removes volumes, so it runs only where ``docker`` is the stand-in.
    only_here = '[ "$(command -v docker)" -ef bin/docker ] || exit 99; exec bash "$0"'
    result = subprocess.run(
        [shutil.which("bash"), "-c", only_here, "scripts/reset-dev.sh"],
        cwd=installation,
        env={
            **os.environ,
            "PATH": str(installation / "bin") + os.pathsep + os.environ["PATH"],
            "DOCKER_CALLS": str(installation / "docker-calls"),
            "COMPOSE_FILE": "/srv/another/docker-compose.yml",
            "COMPOSE_PROJECT_NAME": "freesdn-pro",
        },
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if not development:
        assert result.returncode == 1
        assert not (installation / "docker-calls").exists()
        return
    assert result.returncode == 0, result.stderr
    assert "project:freesdn-pro" not in result.stdout
    calls = (installation / "docker-calls").read_text().splitlines()
    files = "--env-file .env.dev -f docker-compose.yml -f docker-compose.dev.yml"
    files += " -f docker-compose.override.yml" if override else ""
    assert [c for c in calls if c.startswith("compose")] == [
        f"compose {files} down --volumes",
        f"compose {files} up -d",
        f"compose {files} exec -T postgres pg_isready -U freesdn",
    ]


def test_the_reset_needs_the_name_of_the_development_stack(installation):
    """E1124: without COMPOSE_PROJECT_NAME Compose takes the folder's name, which can be
    another stack's, and the reset removes all volumes, the backups among them."""
    script = installation / "scripts/reset-dev.sh"
    script.write_text((ROOT / "scripts/reset-dev.sh").read_text())
    example = (installation / ".env.dev.example").read_text()
    assert "COMPOSE_PROJECT_NAME=freesdn-dev\n" in example
    (installation / ".env.dev").write_text(example.replace("COMPOSE_PROJECT_NAME=", "# "))
    result = subprocess.run(
        [shutil.which("bash"), str(script)],
        env={
            **os.environ,
            "PATH": str(installation / "bin") + os.pathsep + os.environ["PATH"],
            "DOCKER_CALLS": str(installation / "docker-calls"),
            "COMPOSE_PROJECT_NAME": "freesdn-pro",
        },
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 1
    assert "COMPOSE_PROJECT_NAME" in result.stdout
    assert not (installation / "docker-calls").exists()


def test_the_reset_on_windows_names_its_files_too():
    text = (ROOT / "scripts/reset-dev.ps1").read_text(encoding="utf-8")
    assert re.findall(r"^docker compose (.+?)(?: 2>.*)?$", text, re.MULTILINE) == [
        "@ComposeArgs down --volumes",
        "@ComposeArgs up -d",
    ]
    # E1124: of the development stack only, whatever the shell names.
    assert '$ComposeArgs = @("--env-file", ".env.dev") + $ComposeArgs' in text
    assert "$env:COMPOSE_PROJECT_NAME = $null" in text
    refusal = text.index("if (-not $Project)")
    assert text.index("env_value.py .env.dev COMPOSE_PROJECT_NAME") < refusal
    assert refusal < text.index("down --volumes")


@pytest.mark.parametrize("tier", ["pro", "max"])
def test_without_a_tier_no_second_freesdn_is_made(installation, tier):
    """E1118: ``./install.sh`` alone is Lite: on a Pro or Max host it made a second, empty
    FreeSDN with volumes of its own, or failed on its ports."""
    assert run(installation, "--tier", tier).returncode == 0
    (installation / "docker-calls").unlink()
    result = run(installation)
    assert result.returncode == 3
    assert f"--tier {tier}" in result.stderr
    assert not (installation / ".env.lite").exists()
    assert not (installation / "docker-calls").exists()
    # Asked for by name it is made. Which of the two is meant is not guessed after that, as
    # start.sh does not either.
    assert run(installation, "--tier", "lite").returncode == 0
    result = run(installation)
    assert result.returncode == 3
    assert f"(lite {tier})" in result.stderr
    (installation / f".env.{tier}").unlink()
    assert run(installation).returncode == 0


def _docker(installation, body):
    """The stand-in, which also answers."""
    docker = installation / "bin/docker"
    docker.write_text(docker.read_text() + body)


def test_an_upgrade_that_would_drop_an_overlay_changes_nothing(installation):
    """E1115: it took the VPN out of the running stack and reported success."""
    for name in ("docker-compose.yml", "docker-compose.vpn.yml", "docker-compose.override.yml"):
        (installation / name).write_text("services: {}\n")
    assert run(installation, "--tier", "pro").returncode == 0
    path = installation / ".env.pro"
    before = path.read_text(), path.stat().st_mtime_ns
    _docker(
        installation,
        f'[ "$1" = ps ] && echo "{installation}/docker-compose.yml,'
        f'{installation}/docker-compose.vpn.yml"\nexit 0\n',
    )
    (installation / "docker-calls").unlink()

    result = run(installation, "--tier", "pro")

    assert result.returncode == 3
    assert "--overlay docker-compose.vpn.yml" in result.stderr
    assert (path.read_text(), path.stat().st_mtime_ns) == before
    assert " build" not in (installation / "docker-calls").read_text()

    # With what it says the overlay stays, and the override is still the last.
    result = run(installation, "--tier", "pro", "--overlay", "docker-compose.vpn.yml")
    assert result.returncode == 0, result.stderr
    calls = (installation / "docker-calls").read_text().splitlines()
    build = next(line for line in calls if " build " in line)
    assert [word for word in build.split() if word.endswith(".yml")] == [
        "docker-compose.yml",
        "docker-compose.vpn.yml",
        "docker-compose.override.yml",
    ]


def test_the_installer_remembers_an_overlay_after_a_stop(installation):
    """E1115: with the containers taken down their labels are gone, and the next run of the
    installer left the VPN out."""
    (installation / "docker-compose.vpn.yml").write_text("services: {}\n")
    started = subprocess.run(
        [shutil.which("bash"), "install.sh", "--skip-prereqs"]
        + ["--tier", "pro", "--overlay", "docker-compose.vpn.yml"],
        cwd=installation,
        env={
            **{k: v for k, v in os.environ.items() if k not in _SHELL_SETTINGS},
            "PATH": str(installation / "bin") + os.pathsep + os.environ["PATH"],
            "DOCKER_CALLS": str(installation / "docker-calls"),
        },
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert "Stack started" in started.stdout
    result = run(installation, "--tier", "pro")
    assert result.returncode == 3
    assert "--overlay docker-compose.vpn.yml" in result.stderr
    kept = run(installation, "--tier", "pro", "--overlay", "docker-compose.vpn.yml")
    assert kept.returncode == 0, kept.stderr


def test_an_overlay_that_is_not_there_is_refused(installation):
    result = run(installation, "--overlay", "docker-compose.vpn.yml")
    assert result.returncode == 3
    assert "docker-compose.vpn.yml" in result.stderr
    assert not (installation / ".env.lite").exists()


def test_a_start_that_fails_shows_what_failed(installation):
    """E1117: whatever went wrong, the installer spoke of ports. It shows the containers and
    the end of the API's log, where the migrations are, without a secret of the file."""
    assert run(installation).returncode == 0
    secret = values(installation / ".env.lite")["POSTGRES_PASSWORD"]
    _docker(
        installation,
        'case " $* " in\n'
        '  *" up -d "*) exit 1 ;;\n'
        '  *" ps --all "*) echo "freesdn-lite-api-1 (unhealthy)" ;;\n'
        f'  *" logs "*) echo "migration 081 failed for {secret}" ;;\n'
        "esac\n",
    )
    result = subprocess.run(
        [shutil.which("bash"), "install.sh", "--skip-prereqs"],
        cwd=installation,
        env={
            **{k: v for k, v in os.environ.items() if k not in _SHELL_SETTINGS},
            "PATH": str(installation / "bin") + os.pathsep + os.environ["PATH"],
            "DOCKER_CALLS": str(installation / "docker-calls"),
        },
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 1
    assert "freesdn-lite-api-1 (unhealthy)" in result.stdout
    assert "migration 081 failed for ***" in result.stdout
    assert secret not in result.stdout + result.stderr


@pytest.mark.parametrize(
    ("names", "removed"),
    [
        (["freesdn-lite-db-1", "aa2250a3f4b6_freesdn-lite-api-1"], ["id1"]),
        (["freesdn-lite-db-1", "freesdn-lite-api-1"], []),
        (["my-aa2250a3f4b6_own-1", "AA2250A3F4B6_own-1"], []),
        ([], []),
    ],
)
def test_a_start_after_one_that_was_broken_off(installation, names, removed):
    """E1851: Ctrl-C while the containers were replaced left a new one, never started, under a
    temporary name. The next run ended on it, or left its service down and said nothing."""
    assert run(installation).returncode == 0
    (installation / "docker-calls").unlink()
    answers = "".join(f'  "inspect "*" id{n}") echo "/{x}" ;;\n' for n, x in enumerate(names))
    ids = " ".join(f"id{n}" for n in range(len(names)))
    _docker(
        installation,
        f'case "$*" in\n{answers}  *" ps --all --quiet --status created") echo "{ids}" ;;\n'
        "esac\nexit 0\n",
    )
    result = subprocess.run(
        [shutil.which("bash"), "install.sh", "--skip-prereqs"],
        cwd=installation,
        env={
            **{k: v for k, v in os.environ.items() if k not in _SHELL_SETTINGS},
            "PATH": str(installation / "bin") + os.pathsep + os.environ["PATH"],
            "DOCKER_CALLS": str(installation / "docker-calls"),
        },
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    calls = (installation / "docker-calls").read_text().splitlines()
    assert "Stack started" in result.stdout, result.stderr
    assert [line for line in calls if line.startswith("rm ")] == [f"rm {x}" for x in removed]
    (start,) = [n for n, line in enumerate(calls) if line.endswith(" up -d")]
    assert all(calls.index(f"rm {x}") < start for x in removed)
    assert ("was broken off" in result.stdout) is bool(removed)


def test_without_an_override_file_nothing_is_said_or_added(installation):
    result = run(installation)
    assert result.returncode == 0, result.stderr
    assert "override" not in result.stdout + (installation / "docker-calls").read_text()


def _warnings(result):
    return [line for line in result.stdout.splitlines() if "[WARN]" in line]


@pytest.mark.parametrize("tier", ["lite", "pro", "max", "dev"])
def test_a_monitor_only_switch_in_a_plain_env_is_not_passed_over(installation, tier):
    """E568: the comments said "in .env", which install.sh never reads, and the devices
    stayed writable without a word."""
    (installation / ".env").write_text("ADAPTER_READ_ONLY=true\n")
    flags = ["--dev"] if tier == "dev" else ["--tier", tier]
    (installation / f".env.{tier}.example").write_text(
        (installation / f".env.{tier}.example").read_text() + "\nADAPTER_READ_ONLY=false\n"
    )
    result = run(installation, *flags)
    assert result.returncode == 0, result.stderr
    (line,) = _warnings(result)
    assert "ADAPTER_READ_ONLY=true in .env has no effect" in line
    assert f".env.{tier}" in line
    # Nothing is merged, and the file that is read stays the same.
    assert values(installation / f".env.{tier}")["ADAPTER_READ_ONLY"] == "false"
    call = (installation / "docker-calls").read_text().splitlines()[-1]
    assert f"--env-file .env.{tier} " in call


def test_other_settings_in_a_plain_env_are_named_without_their_values(installation):
    assert run(installation, "--tier", "pro").returncode == 0
    kept = values(installation / ".env.pro")
    (installation / ".env").write_text(
        f"SECRET_KEY={kept['SECRET_KEY']}\n"
        "POSTGRES_PASSWORD=not-the-one-in-use\n"
        "# LOG_LEVEL=DEBUG\n"
        "ONLY_HERE=private-value\n"
        "EMPTY=\n"
        "ADAPTER_READ_ONLY=no\n"
    )
    result = run(installation, "--tier", "pro")
    assert result.returncode == 0, result.stderr
    (line,) = _warnings(result)
    assert line.endswith("without effect: ADAPTER_READ_ONLY, ONLY_HERE, POSTGRES_PASSWORD.")
    assert "not-the-one-in-use" not in result.stdout + result.stderr
    assert "private-value" not in result.stdout + result.stderr
    assert values(installation / ".env.pro") == kept


@pytest.mark.parametrize("plain", [None, "", "same"])
def test_no_or_the_same_plain_env_says_nothing(installation, plain):
    assert run(installation).returncode == 0
    if plain is not None:
        text = (installation / ".env.lite").read_text() if plain else ""
        (installation / ".env").write_text(text)
    result = run(installation)
    assert result.returncode == 0, result.stderr
    assert _warnings(result) == []


def test_a_setting_of_the_shell_is_used_whatever_the_files_say(installation):
    (installation / ".env").write_text("ADAPTER_READ_ONLY=true\n")
    result = run(installation, shell={"ADAPTER_READ_ONLY": "true"})
    assert result.returncode == 0, result.stderr
    assert _warnings(result) == []


def test_an_upgrade_lists_the_settings_that_begin_to_work(installation):
    """Compose did not pass these on before 27.01. A line tried once without effect and
    forgotten would open the registration page or lift the request limit with an upgrade."""
    assert run(installation, "--tier", "pro").returncode == 0
    path = installation / ".env.pro"
    path.write_text(
        path.read_text() + "ALLOW_REGISTRATION=true\n"
        "RATE_LIMIT_ENABLED=False\n"
        "RATE_LIMIT_RPM=5000\n"
        "PASSWORD_MIN_LENGTH=12\n"
        "PASSWORD_REQUIRE_DIGIT=yes\n"
        "ENFORCE_ORG_QUOTAS=\n"
        "AUDIT_HMAC_KEY=private-audit-key\n"
    )
    path.chmod(0o600)
    kept = path.read_text()
    result = run(installation, "--tier", "pro")
    assert result.returncode == 0, result.stderr
    notes = _warnings(result)
    assert "Set in .env.pro, without effect before 27.01, and used from now on" in notes[0]
    assert len(notes) == 5  # those that differ from the default
    said = [line.partition("[WARN]")[2] for line in notes[1:]]
    assert "ALLOW_REGISTRATION=true (default: false): whether people can create an" in said[0]
    assert "RATE_LIMIT_ENABLED=False (default: true)" in said[1]
    assert "RATE_LIMIT_RPM=5000 (default: 600)" in said[2]
    # Not one of those to take out again: FreeSDN has signed with it from its start on.
    assert "used from now on: AUDIT_HMAC_KEY, the key the audit log is signed with" in said[3]
    assert "Keep it once FreeSDN has started with it" in said[3]
    assert "before that start" in said[3]
    # Before anything is built or started.
    assert result.stdout.index(notes[0]) < result.stdout.index("Building images")
    assert "private-audit-key" not in result.stdout + result.stderr
    assert path.read_text() == kept


def test_nobody_is_told_to_take_out_the_audit_key_after_the_start(installation):
    """The list is shown at the end as well, when FreeSDN has started. Taken out then, the
    check of the audit log failed for 90 days."""
    _with(installation, "pro", "AUDIT_HMAC_KEY=private-audit-key")
    result = run(installation, "--tier", "pro")
    assert result.returncode == 0, result.stderr
    notes = _warnings(result)
    assert notes and all("Keep it once FreeSDN has started" in note for note in notes)
    assert "run ./install.sh again" not in "".join(notes)


@pytest.mark.parametrize("tier", ["lite", "pro", "max", "dev"])
def test_a_new_installation_has_no_such_setting(installation, tier):
    result = run(installation, *(["--dev"] if tier == "dev" else ["--tier", tier]))
    assert result.returncode == 0, result.stderr
    assert "without effect before 27.01" not in result.stdout


def test_the_settings_listed_are_the_ones_compose_passes_since_then():
    """Each with the value Compose uses without it."""
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = compose.partition("The other documented settings")[2].partition("x-logging:")[0]
    passed = dict(re.findall(r"^  (\w+): \$\{\1:-(.*)\}$", block, re.MULTILINE))
    assert len(passed) > 30
    listed = {k: v[0] for k, v in config_module().SETTINGS_SINCE_27_01.items()}
    # Passed elsewhere in the file, and new as well.
    assert listed.pop("NOTIFICATION_ALLOWED_HOSTS") == ""
    assert listed == passed


@pytest.mark.parametrize(
    ("subnets", "entry"),
    [("192.168.1.0/24,camera-lan", 2), ("10.0.0.0/33", 1), ("192.168.1.0/24 10.0.0.0/8", 1)],
)
def test_a_malformed_camera_subnet_stops_the_installer(installation, subnets, entry):
    """The application read it at its start, so an upgrade ended in a traceback."""
    path = _with(installation, "pro", f"ALLOWED_CAMERA_SUBNETS={subnets}")
    before = path.read_bytes()
    (installation / "docker-calls").unlink()
    result = run(installation, "--tier", "pro")
    assert result.returncode != 0
    assert f"ALLOWED_CAMERA_SUBNETS in .env.pro: entry {entry} is not a network" in result.stderr
    assert "Traceback" not in result.stderr
    assert path.read_bytes() == before
    # Nothing was built: Docker was only asked what is running (E1115).
    calls = (installation / "docker-calls").read_text().splitlines()
    assert [line.split()[0] for line in calls] == ["ps"]


def test_camera_subnets_that_can_be_read_are_accepted(installation):
    subnets = "192.168.1.0/24, 10.1.2.3/8, fd00::/8,"
    path = _with(installation, "pro", f"ALLOWED_CAMERA_SUBNETS={subnets}")
    before = values(path)
    assert run(installation, "--tier", "pro").returncode == 0
    assert values(path)["ALLOWED_CAMERA_SUBNETS"] == before["ALLOWED_CAMERA_SUBNETS"]


def test_a_plain_env_that_cannot_be_read_does_not_stop_the_installer(installation):
    (installation / ".env").write_text("NOTES='never closed\nADAPTER_READ_ONLY=true\n")
    result = run(installation)
    assert result.returncode == 0, result.stderr
    (line,) = _warnings(result)
    assert "could not be read" in line


def test_rerun_tightens_permissions_without_rotating_vault_or_passwords(installation):
    assert run(installation).returncode == 0
    path = installation / ".env.lite"
    before = values(path)
    path.chmod(0o644)
    result = run(
        installation, "--domain", "controller.example.com", "--email", "ops@example.com"
    )
    assert result.returncode == 0, result.stderr
    after = values(path)
    for key in (
        "SECRET_KEY",
        "ENCRYPTION_SALT",
        "JWT_SIGNING_KEY",
        "POSTGRES_PASSWORD",
        "LOGDB_PASSWORD",
        "REDIS_PASSWORD",
        "SLA_REPORT_DELIVERY_EPOCH",
    ):
        assert after[key] == before[key]
    assert (
        after["FRONTEND_URL"]
        == after["PUBLIC_BASE_URL"]
        == "https://controller.example.com"
    )
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "kind", ["symlink", "dangling", "hardlink", "directory", "fifo"]
)
def test_unsafe_configuration_target_is_never_followed_or_modified(installation, kind):
    path = installation / ".env.lite"
    sentinel = installation / "sentinel"
    sentinel.write_text("do not change\n")
    if kind == "symlink":
        path.symlink_to(sentinel)
    elif kind == "dangling":
        path.symlink_to(installation / "absent")
    elif kind == "hardlink":
        os.link(sentinel, path)
    elif kind == "directory":
        path.mkdir()
    else:
        os.mkfifo(path)
    result = run(installation)
    assert result.returncode == 3
    assert sentinel.read_text() == "do not change\n"
    assert not (installation / "docker-calls").exists()
    assert not (installation / "absent").exists()


@pytest.mark.parametrize(
    "args",
    [
        ["--tier"],
        ["--domain"],
        ["--email"],
        ["--unexpected"],
        ["--tier", "wrong"],
        ["--domain", "https://example.com"],
        ["--domain", "host:443"],
        ["--domain", "example.com\nADAPTER_READ_ONLY=false"],
        ["--domain", "example.com$INJECT"],
        ["--domain", "-invalid.example"],
        ["--email", "ops@example.com"],
        ["--domain", "example.com", "--email", "ops@example.com\nSECRET_KEY=x"],
    ],
)
def test_bad_arguments_do_not_generate_configuration_or_start_docker(
    installation, args
):
    result = run(installation, *args)
    assert result.returncode == 3
    assert not (installation / ".env.lite").exists()
    assert not (installation / "docker-calls").exists()


def test_two_fresh_installs_get_distinct_credentials(installation, tmp_path):
    assert run(installation).returncode == 0
    previous = values(installation / ".env.lite")
    (installation / ".env.lite").unlink()
    assert run(installation).returncode == 0
    current = values(installation / ".env.lite")
    for key in (
        "SECRET_KEY",
        "ENCRYPTION_SALT",
        "POSTGRES_PASSWORD",
        "LOGDB_PASSWORD",
        "REDIS_PASSWORD",
    ):
        assert previous[key] != current[key]


@pytest.mark.parametrize("tier", ["lite", "pro", "max"])
def test_every_tier_gets_a_metrics_scrape_token(installation, tier):
    """The bundled Prometheus scrapes /metrics with this token.

    It used to be commented out in every tier example, so no install had one:
    in production /metrics is not served without it, FreeSDN's own Prometheus
    target was DOWN (404) and none of the API alert rules could ever fire.
    """
    result = run(installation, "--tier", tier)
    assert result.returncode == 0, result.stderr
    env = values(installation / (".env." + tier))
    token = env.get("METRICS_AUTH_TOKEN", "")
    assert "__CHANGE_ME__" not in token
    assert len(token) >= 32
    assert token not in result.stdout + result.stderr
    assert token not in {env[k] for k in ("SECRET_KEY", "REDIS_PASSWORD")}


@pytest.mark.parametrize("how", ["absent", "commented", "placeholder"])
def test_rerun_adds_a_missing_metrics_token_without_touching_other_secrets(
    installation, how
):
    assert run(installation, "--tier", "max").returncode == 0
    path = installation / ".env.max"
    lines = [
        line
        for line in path.read_text().splitlines()
        if not line.startswith("METRICS_AUTH_TOKEN=")
    ]
    if how == "commented":
        lines.append("# METRICS_AUTH_TOKEN=__CHANGE_ME__   # openssl rand -hex 32")
    elif how == "placeholder":
        lines.append("METRICS_AUTH_TOKEN=__CHANGE_ME__")
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)
    before = values(path)

    result = run(installation, "--tier", "max")
    assert result.returncode == 0, result.stderr
    after = values(path)
    token = after["METRICS_AUTH_TOKEN"]
    assert len(token) >= 32 and "__CHANGE_ME__" not in token
    # Named, never printed.
    assert "METRICS_AUTH_TOKEN" in result.stdout
    assert token not in result.stdout + result.stderr
    for key, value in before.items():
        if key != "METRICS_AUTH_TOKEN":
            assert after[key] == value, key

    # A later run neither rotates nor duplicates it.
    assert run(installation, "--tier", "max").returncode == 0
    assigned = [
        line
        for line in path.read_text().splitlines()
        if line.startswith("METRICS_AUTH_TOKEN=")
    ]
    assert assigned == ["METRICS_AUTH_TOKEN=" + token]


def test_an_operator_chosen_metrics_token_is_kept(installation):
    assert run(installation, "--tier", "pro").returncode == 0
    path = installation / ".env.pro"
    text = "\n".join(
        "METRICS_AUTH_TOKEN=operator-chosen-scrape-token-0123456789"
        if line.startswith("METRICS_AUTH_TOKEN=")
        else line
        for line in path.read_text().splitlines()
    )
    path.write_text(text + "\n")
    path.chmod(0o600)
    assert run(installation, "--tier", "pro").returncode == 0
    assert (
        values(path)["METRICS_AUTH_TOKEN"] == "operator-chosen-scrape-token-0123456789"
    )


def config_module():
    spec = importlib.util.spec_from_file_location(
        "install_config_under_test", ROOT / "scripts/install_config.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("existing", [False, True])
def test_unenforceable_permissions_never_publish_secrets(
    tmp_path, monkeypatch, existing
):
    module = config_module()
    path = tmp_path / ".env.lite"
    if existing:
        path.write_text("existing-private-value\n")
    previous = path.stat() if existing else None
    original = os.fstat

    def public_permissions(fd):
        info = list(original(fd))
        info[0] |= 0o044
        return os.stat_result(info)

    monkeypatch.setattr(module.os, "fstat", public_permissions)
    with pytest.raises(ValueError, match="Filesystem cannot enforce"):
        module.write_private(path, "new-private-value\n", previous)
    if existing:
        assert path.read_text() == "existing-private-value\n"
    else:
        assert not path.exists()
    assert not list(tmp_path.glob(".env.lite.*"))


def test_concurrent_change_is_preserved_instead_of_overwritten(tmp_path):
    module = config_module()
    path = tmp_path / ".env.lite"
    path.write_text("original\n")
    _, previous = module.read_existing(path)
    path.write_text("concurrent credential change\n")
    with pytest.raises(ValueError, match="changed during installation"):
        module.write_private(path, "stale configuration\n", previous)
    assert path.read_text() == "concurrent credential change\n"
    assert not list(tmp_path.glob(".env.lite.*"))


@pytest.mark.parametrize("tier", ["lite", "pro", "max"])
def test_backup_key_path_is_precreated_as_an_empty_file(installation, tier):
    """Compose turns a missing bind source into a root-owned DIRECTORY (verified on
    Docker 29 / Compose 5.5.1), after which `gpg --export > secrets/backup-public.asc`
    fails. The installer pre-creates the file instead."""
    (installation / "secrets").mkdir()
    result = run(installation, "--tier", tier)
    assert result.returncode == 0, result.stderr
    key = installation / "secrets/backup-public.asc"
    info = os.lstat(key)
    assert stat.S_ISREG(info.st_mode)
    assert info.st_size == 0
    assert info.st_mode & 0o777 == 0o644
    assert "Database backups are OFF" in result.stdout
    assert "backup-keygen.sh" in result.stdout
    assert values(installation / (".env." + tier))["BACKUP_GPG_RECIPIENT"] == ""


def test_backup_key_placeholder_never_replaces_an_installed_key(installation):
    (installation / "secrets").mkdir()
    key = installation / "secrets/backup-public.asc"
    key.write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\n")
    inode = key.stat().st_ino
    result = run(installation, "--tier", "max")
    assert result.returncode == 0, result.stderr
    assert key.read_text() == "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
    assert key.stat().st_ino == inode
    assert "Database backups are OFF" not in result.stdout


@pytest.mark.parametrize("kind", ["directory", "symlink"])
def test_backup_key_placeholder_reports_but_never_follows_odd_paths(installation, kind):
    (installation / "secrets").mkdir()
    key = installation / "secrets/backup-public.asc"
    elsewhere = installation / "elsewhere"
    if kind == "directory":
        key.mkdir()
    else:
        key.symlink_to(elsewhere)
    result = run(installation, "--tier", "pro")
    assert result.returncode == 0, result.stderr
    assert not elsewhere.exists()
    if kind == "directory":
        assert key.is_dir()
        assert "is a directory" in result.stdout
        assert "sudo rmdir" in result.stdout
    else:
        assert key.is_symlink()


def test_dev_installation_creates_no_backup_key_placeholder(installation):
    (installation / "secrets").mkdir()
    assert run(installation, "--dev").returncode == 0
    assert not (installation / "secrets/backup-public.asc").exists()


@pytest.mark.parametrize("tier", ["lite", "pro", "max"])
def test_a_new_installation_serves_https(installation, tier):
    """26.11.3: Lite used to start on plain HTTP (port 8080), where a login
    password can be read on the network. Every tier now starts on HTTPS."""
    result = run(installation, "--tier", tier)
    assert result.returncode == 0, result.stderr
    env = values(installation / (".env." + tier))
    assert env["CADDY_SITE_ADDRESS"] == "localhost"
    assert (env["EDGE_HTTP_PORT"], env["EDGE_HTTPS_PORT"]) == ("80", "443")
    assert env["PUBLIC_BASE_URL"] == "https://localhost"
    assert "Local HTTPS selected" in result.stdout


def test_an_existing_plain_http_lite_installation_keeps_its_ports(installation):
    """Rerunning the installer never moves a running install to other ports."""
    path = installation / ".env.lite"
    old = {"CADDY_SITE_ADDRESS": ":80", "EDGE_HTTP_PORT": "8080", "EDGE_HTTPS_PORT": "8443"}
    lines = []
    for line in (installation / ".env.lite.example").read_text().splitlines():
        key = line.split("=", 1)[0]
        lines.append(key + "=" + old[key] if key in old else line)
    path.write_text("\n".join(lines).replace("__CHANGE_ME__", "x" * 40) + "\n")
    path.chmod(0o600)
    result = run(installation, "--tier", "lite")
    assert result.returncode == 0, result.stderr
    env = values(path)
    assert (env["CADDY_SITE_ADDRESS"], env["EDGE_HTTP_PORT"], env["EDGE_HTTPS_PORT"]) == (
        ":80",
        "8080",
        "8443",
    )
    assert "PUBLIC_BASE_URL" not in env


@pytest.mark.parametrize(
    ("tier", "db_host", "gains"),
    [
        ("max", "pgbouncer", True),
        ("pro", "pgbouncer", True),
        ("max", "postgres", False),
        # Compose reads these as pgbouncer.
        ("max", "pgbouncer # bundled pooler", True),
        ("max", '"pgbouncer" # bundled pooler', True),
        ("pro", "'pgbouncer'", True),
        ("max", "pgbouncer\t# pooler", True),
        # ...and this one as "pgbouncer#pooler" (no space before the #).
        ("max", "pgbouncer#pooler", False),
    ],
)
def test_an_upgrade_pooled_through_pgbouncer_gains_the_run_pool(
    installation, tier, db_host, gains
):
    """an environment file from before automation runs had a
    pool of their own kept no RUN_DB_NAME through an upgrade, so their bookkeeping stayed
    on the main PgBouncer pool. A file pooled through the bundled PgBouncer gains it;
    one on PostgreSQL directly does not (that alias exists only in PgBouncer)."""
    assert run(installation, "--tier", tier).returncode == 0
    path = installation / (".env." + tier)
    lines = [
        line
        for line in path.read_text().splitlines()
        if not line.startswith(("RUN_DB_NAME=", "RESULT_DB_NAME=", "DB_HOST=", "DB_PORT="))
    ]
    lines.append("DB_HOST=" + db_host)
    lines.append("DB_PORT=" + ("6432" if gains else "5432"))
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)
    before = values(path)

    result = run(installation, "--tier", tier)

    assert result.returncode == 0, result.stderr
    after = values(path)
    assert after.get("RUN_DB_NAME") == ("freesdn_runs" if gains else None)
    assert after.get("RESULT_DB_NAME") == ("freesdn_results" if gains else None)
    assert ("RUN_DB_NAME" in result.stdout) is gains
    for key, value in before.items():
        assert after[key] == value, key
    # A later run neither duplicates nor changes it.
    assert run(installation, "--tier", tier).returncode == 0
    assert [
        line for line in path.read_text().splitlines() if line.startswith("RUN_DB_NAME=")
    ] == (["RUN_DB_NAME=freesdn_runs"] if gains else [])


def test_an_operator_chosen_run_pool_setting_is_kept(installation):
    assert run(installation, "--tier", "max").returncode == 0
    path = installation / ".env.max"
    path.write_text(
        "\n".join(
            "RUN_DB_NAME=" if line.startswith("RUN_DB_NAME=") else line
            for line in path.read_text().splitlines()
        )
        + "\n"
    )
    path.chmod(0o600)

    assert run(installation, "--tier", "max").returncode == 0

    assert values(path)["RUN_DB_NAME"] == ""


@pytest.mark.parametrize(
    ("tier", "gains"),
    [("max", "1100"), ("pro", None), ("lite", None)],
)
def test_an_upgrade_straight_to_postgres_gains_a_limit_for_its_pools(installation, tier, gains):
    """a Max install upgraded while connecting
    straight to PostgreSQL needs about a thousand connections (both APIs' pools at
    their largest), above the default 400; Lite and Pro fit it and gain nothing."""
    assert run(installation, "--tier", tier).returncode == 0
    path = installation / (".env." + tier)
    lines = [
        line
        for line in path.read_text().splitlines()
        if not line.startswith(("RUN_DB_NAME=", "DB_HOST=", "DB_PORT="))
    ]
    lines += ["DB_HOST=postgres # direct", "DB_PORT=5432"]
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)

    result = run(installation, "--tier", tier)

    assert result.returncode == 0, result.stderr
    assert values(path).get("POSTGRES_MAX_CONNECTIONS") == gains
    assert ("POSTGRES_MAX_CONNECTIONS" in result.stdout) is (gains is not None)


def test_an_operator_chosen_connection_limit_is_kept(installation):
    assert run(installation, "--tier", "max").returncode == 0
    path = installation / ".env.max"
    lines = [
        line
        for line in path.read_text().splitlines()
        if not line.startswith(("RUN_DB_NAME=", "DB_HOST=", "DB_PORT="))
    ]
    lines += ["DB_HOST=postgres", "DB_PORT=5432", "POSTGRES_MAX_CONNECTIONS=300"]
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)

    assert run(installation, "--tier", "max").returncode == 0

    assert values(path)["POSTGRES_MAX_CONNECTIONS"] == "300"


# ── release gate 03, ───────────────────────────────────────────────


def _with(installation, tier, *lines):
    """An existing file of ``tier`` with ``lines`` in place of its DB_HOST, DB_PORT,
    RUN_DB_NAME, WEB_CONCURRENCY and POSTGRES_MAX_CONNECTIONS (the setup run may have
    written one for the lines of a previous call)."""
    assert run(installation, "--tier", tier).returncode == 0
    path = installation / (".env." + tier)
    kept = [
        line
        for line in path.read_text().splitlines()
        if not line.startswith(
            (
                "RUN_DB_NAME=",
                "DB_HOST=",
                "DB_PORT=",
                "WEB_CONCURRENCY=",
                "POSTGRES_MAX_CONNECTIONS=",
            )
        )
    ]
    path.write_text("\n".join([*kept, *lines]) + "\n")
    path.chmod(0o600)
    return path


@pytest.mark.parametrize(
    ("db_host", "shell", "gains"),
    [
        pytest.param("${POOL_HOST:-pgbouncer}", {}, True, id="a default"),
        pytest.param("${POOL_HOST-pgbouncer}", {}, True, id="a default when unset"),
        pytest.param("${POOL_HOST:-pgbouncer}", {"POOL_HOST": "postgres"}, False, id="set"),
        pytest.param("$POOL_HOST", {"POOL_HOST": "pgbouncer"}, True, id="a bare reference"),
        pytest.param("postgres", {"DB_HOST": "pgbouncer"}, True, id="the shell's own"),
        pytest.param("'${POOL_HOST:-pgbouncer}'", {}, False, id="single quotes: literal"),
        # Compose resolves from the shell and earlier lines only.
        pytest.param("${DB_HOST:-pgbouncer}", {}, True, id="a self-default"),
        pytest.param("${DB_HOST:-pgbouncer}", {"DB_HOST": "postgres"}, False, id="self, shell"),
    ],
)
def test_an_upgrade_reads_the_pooler_as_compose_does(installation, db_host, shell, gains):
    """``DB_HOST=${POOL_HOST:-pgbouncer}`` connects to
    the bundled PgBouncer, and the installer read it as written: no RUN_DB_NAME."""
    path = _with(installation, "max", "DB_HOST=" + db_host, "DB_PORT=6432")

    result = run(installation, "--tier", "max", shell=shell)

    assert result.returncode == 0, result.stderr
    assert (values(path).get("RUN_DB_NAME") == "freesdn_runs") is gains


def test_an_exported_assignment_is_its_key(installation):
    """``export DB_HOST=pgbouncer`` is DB_HOST to Compose; ``export RUN_DB_NAME=`` is
    the operator's RUN_DB_NAME."""
    path = _with(installation, "max", "export DB_HOST=pgbouncer", "DB_PORT=6432")
    assert run(installation, "--tier", "max").returncode == 0
    assert values(path).get("RUN_DB_NAME") == "freesdn_runs"

    path = _with(
        installation, "max", "export DB_HOST=pgbouncer", "DB_PORT=6432", "export RUN_DB_NAME="
    )
    assert run(installation, "--tier", "max").returncode == 0
    assert "RUN_DB_NAME" not in values(path)


def test_a_direct_upgrade_sizes_with_the_worker_count_compose_uses(installation):
    """``WEB_CONCURRENCY=${API_WORKERS:-4}`` was not a
    number to the installer, which sized two workers' pools."""
    limits = {}
    for written in ("8", "${API_WORKERS:-8}"):
        path = _with(
            installation, "max", "DB_HOST=postgres", "DB_PORT=5432", "WEB_CONCURRENCY=" + written
        )
        assert "POSTGRES_MAX_CONNECTIONS" not in values(path)
        assert run(installation, "--tier", "max").returncode == 0
        limits[written] = int(values(path)["POSTGRES_MAX_CONNECTIONS"])
    assert limits["8"] == limits["${API_WORKERS:-8}"] > 1100


@pytest.mark.parametrize(
    ("lines", "refused"),
    [
        # An error form whose name is unset is refused before this, as Compose refuses
        # the file (test_an_upgrade_stops_before_changing_a_file_compose_refuses).
        pytest.param(["DB_HOST=${POOL_HOST:+pgbouncer}"], "DB_HOST", id="an alternative"),
        pytest.param(["DB_HOST=${A:-${B:-pgbouncer}}"], "DB_HOST", id="nested"),
        pytest.param(
            ["DB_HOST=postgres", "WEB_CONCURRENCY=${API_WORKERS:+4}"],
            "WEB_CONCURRENCY",
            id="a sizing setting",
        ),
        pytest.param(
            ["POOL_HOST=${MISSING:+x}", "DB_HOST=${POOL_HOST:-pgbouncer}"],
            "DB_HOST",
            id="a reference to a line it cannot resolve",
        ),
    ],
)
def test_a_setting_the_installer_cannot_resolve_refuses_the_upgrade(installation, lines, refused):
    """refused with the key named (never its value),
    nothing written."""
    path = _with(installation, "max", *lines)
    before = path.read_bytes()

    result = run(installation, "--tier", "max")

    assert result.returncode != 0
    assert refused in result.stderr and "cannot read as Docker Compose does" in result.stderr
    assert "set POOL_HOST" not in result.stderr + result.stdout
    assert path.read_bytes() == before


def test_an_unresolved_setting_the_upgrade_does_not_need_is_left_alone(installation):
    path = _with(installation, "max", "DB_HOST=pgbouncer", "WEB_CONCURRENCY=${API_WORKERS:+4}")

    result = run(installation, "--tier", "max")

    assert result.returncode == 0, result.stderr
    assert values(path)["RUN_DB_NAME"] == "freesdn_runs"


# ── release gate 03, ───────────────────────────────────────────────


@pytest.mark.parametrize(
    ("lines", "gains"),
    [
        pytest.param(
            ["DB_HOST=${POOL_HOST:-pgbouncer}", "DB_PORT=6432", "POOL_HOST=postgres"],
            True,
            id="a later line is not seen",
        ),
        pytest.param(
            ["POOL_HOST=postgres", "DB_HOST=${POOL_HOST:-pgbouncer}", "DB_PORT=5432"],
            False,
            id="an earlier line is",
        ),
        pytest.param(
            ["DB_HOST=postgres", "DB_PORT=6432", "DB_HOST=pgbouncer"],
            True,
            id="the last assignment wins",
        ),
        pytest.param(
            ["POOL_HOST=${MISSING:+x}", "DB_HOST=pgbouncer", "DB_PORT=6432"],
            True,
            id="an unresolved line the decision does not read",
        ),
    ],
)
def test_an_upgrade_reads_the_file_in_order_as_compose_does(installation, lines, gains):
    """the installer resolved a reference from the
    whole file; Compose resolves it from the shell and the lines before it."""
    path = _with(installation, "max", *lines)

    result = run(installation, "--tier", "max")

    assert result.returncode == 0, result.stderr
    assert (values(path).get("RUN_DB_NAME") == "freesdn_runs") is gains


def test_a_worker_count_from_a_later_line_is_not_seen(installation):
    limits = {}
    for lines in (["WEB_CONCURRENCY=8"], ["WEB_CONCURRENCY=${API_WORKERS:-8}", "API_WORKERS=2"]):
        path = _with(installation, "max", "DB_HOST=postgres", "DB_PORT=5432", *lines)
        assert run(installation, "--tier", "max").returncode == 0
        limits[len(lines)] = int(values(path)["POSTGRES_MAX_CONNECTIONS"])
    assert limits[1] == limits[2]


def test_an_operator_s_own_limit_needs_no_sizing(installation):
    """a pool setting the installer cannot resolve
    refused an upgrade whose file already names its own connection limit."""
    path = _with(
        installation,
        "max",
        "DB_HOST=postgres",
        "DB_PORT=5432",
        "WEB_CONCURRENCY=${API_WORKERS:+4}",
        "POSTGRES_MAX_CONNECTIONS=300",
    )

    result = run(installation, "--tier", "max")

    assert result.returncode == 0, result.stderr
    assert values(path)["POSTGRES_MAX_CONNECTIONS"] == "300"


# ── release gate 03, ───────────────────────────────────────────────


@pytest.mark.parametrize(
    ("lines", "gains"),
    [
        pytest.param(["DB_HOST: pgbouncer"], True, id="a colon"),
        pytest.param(["DB_HOST:pgbouncer"], True, id="a colon, no space"),
        pytest.param(["DB_HOST : pgbouncer"], True, id="a space before the colon"),
        pytest.param(["export DB_HOST: pgbouncer"], True, id="exported, a colon"),
        pytest.param(["DB_HOST: 'pgbouncer'"], True, id="a colon, quoted"),
        pytest.param(["DB_HOST:=pgbouncer"], False, id="the first delimiter is the colon"),
        pytest.param(["DB_HOST=pg: bouncer"], False, id="a colon in the value"),
        pytest.param(["DB_HOST=pgbouncer", "DB_HOST: postgres"], False, id="the last wins"),
        pytest.param(["DB_HOST: postgres", "DB_HOST=pgbouncer"], True, id="the last, an ="),
    ],
)
def test_an_upgrade_reads_a_colon_as_compose_does(installation, lines, gains):
    """Compose reads ``KEY: value`` as an
    assignment; the installer skipped every line without ``=``, so a pooled install
    written ``DB_HOST: pgbouncer`` read as direct PostgreSQL and its runs stayed on the
    main pool. Checked against Docker Compose v5.8.1 on the build host."""
    path = _with(installation, "max", *lines)

    result = run(installation, "--tier", "max")

    assert result.returncode == 0, result.stderr
    assert (values(path).get("RUN_DB_NAME") == "freesdn_runs") is gains


def test_a_worker_count_after_a_colon_is_read(installation):
    limits = {}
    for written in ("WEB_CONCURRENCY=8", "WEB_CONCURRENCY: 8"):
        path = _with(installation, "max", "DB_HOST=postgres", "DB_PORT=5432", written)
        assert run(installation, "--tier", "max").returncode == 0
        limits[written] = int(values(path)["POSTGRES_MAX_CONNECTIONS"])
    assert limits["WEB_CONCURRENCY: 8"] == limits["WEB_CONCURRENCY=8"]


@pytest.mark.parametrize(
    ("lines", "gains"),
    [
        pytest.param(
            ["DB_HOST=pgbouncer", "NOTES='a", "DB_HOST: postgres", "'"], True, id="single"
        ),
        pytest.param(
            ["DB_HOST=pgbouncer", 'NOTES="a', "DB_HOST=postgres", '"'], True, id="double"
        ),
        pytest.param(
            ["DB_HOST=pgbouncer", 'NOTES="a \\" b', "DB_HOST=postgres", '"'],
            True,
            id="an escaped quote inside",
        ),
        pytest.param(
            ["DB_HOST=pgbouncer", "NOTES='a \\", "DB_HOST=postgres", "'"],
            True,
            id="a backslash in single quotes",
        ),
        pytest.param(
            ["DB_HOST=pgbouncer", "NOTES='it\\'s", "DB_HOST=postgres", "'"],
            True,
            id="an escaped quote in single quotes",
        ),
        pytest.param(
            ["DB_HOST=pgbouncer", "export NOTES='a", "DB_HOST=postgres", "'"],
            True,
            id="exported",
        ),
        pytest.param(
            ["DB_HOST=pgbouncer", "NOTES='a", "", "# x", "DB_HOST=postgres", "' tail"],
            True,
            id="blank and comment lines inside",
        ),
        pytest.param(['NOTES="a', 'b"', "DB_HOST=pgbouncer"], True, id="an assignment after"),
        pytest.param(
            ["DB_HOST=pgbouncer", "NOTES='a", "b' # c", "DB_HOST=postgres"],
            False,
            id="closed, then the last wins",
        ),
        pytest.param(
            ["DB_HOST=pgbouncer", 'NOTES="a\\\\"', "DB_HOST=postgres"],
            False,
            id="an escaped backslash closes",
        ),
    ],
)
def test_an_upgrade_reads_a_quoted_value_across_lines(installation, lines, gains):
    """Compose reads a quoted value to its closing
    quote, across lines; the installer read each line alone, so a line inside a value
    (``DB_HOST: postgres`` in a multiline NOTES) decided the install. Checked against
    Docker Compose v5.8.1 on the build host."""
    path = _with(installation, "max", *lines)

    result = run(installation, "--tier", "max")

    assert result.returncode == 0, result.stderr
    assert (values(path).get("RUN_DB_NAME") == "freesdn_runs") is gains


@pytest.mark.parametrize(
    ("lines", "says"),
    [
        pytest.param(
            ["DB_HOST=pgbouncer", "NOTES='a", "DB_HOST=postgres"], "never closes", id="unclosed"
        ),
        pytest.param(['DB_HOST="pgbouncer\\"', 'x"'], "DB_HOST", id="escapes in DB_HOST"),
    ],
)
def test_an_upgrade_refuses_a_quoted_value_it_cannot_read(installation, lines, says):
    _with(installation, "max", *lines)

    result = run(installation, "--tier", "max")

    assert result.returncode != 0
    assert says in result.stderr


def test_a_single_quoted_value_is_read_as_compose_reads_it() -> None:
    """in single quotes Compose takes a backslash
    before a quote as escaping it (``\\'`` is the quote, the value goes on) and keeps
    every other backslash as written; the installer ended the value at the escaped
    quote. Checked against Docker Compose v5.8.1 on the build host."""
    dotenv_value = config_module().dotenv_value

    assert dotenv_value("'a\\'b' # c") == "a'b"
    assert dotenv_value("'x\\\\'") == "x\\\\"
    assert dotenv_value("'x\\\\\\'y'") == "x\\\\'y"
    assert dotenv_value("'a\\nb'") == "a\\nb"
    assert dotenv_value("'\\''") == "'"


def test_a_setting_is_read_as_compose_reads_it() -> None:
    """the backup-key path was read line by line,
    so a line inside a multiline quoted value after it was taken for the path, and a
    value kept its inline comment. Checked against Docker Compose v5.8.1."""
    env_value = config_module().env_value
    content = (
        "BACKUP_GPG_PUBLIC_KEY_PATH=./secrets/backup-public.asc # the key\n"
        "NOTES='a\nBACKUP_GPG_PUBLIC_KEY_PATH=./secrets/other.asc\n'\n"
    )

    assert env_value(content, "BACKUP_GPG_PUBLIC_KEY_PATH", {}) == "./secrets/backup-public.asc"
    shell = {"BACKUP_GPG_PUBLIC_KEY_PATH": "./mine.asc"}
    assert env_value(content, "BACKUP_GPG_PUBLIC_KEY_PATH", shell) == "./mine.asc"
    assert env_value(content, "NOT_THERE", {}) is None


def test_the_backup_key_placeholder_is_where_compose_reads_the_path(installation):
    """The placeholder is made at the path Compose binds, not at a line inside a
    multiline value after it."""
    (installation / "secrets").mkdir()
    assert run(installation, "--tier", "max").returncode == 0
    path = installation / ".env.max"
    path.write_text(
        path.read_text() + "NOTES='a\nBACKUP_GPG_PUBLIC_KEY_PATH=./secrets/other.asc\n'\n"
    )
    (installation / "secrets/backup-public.asc").unlink()

    result = run(installation, "--tier", "max")

    assert result.returncode == 0, result.stderr
    assert (installation / "secrets/backup-public.asc").is_file()
    assert not (installation / "secrets/other.asc").exists()
    assert "public key is in ./secrets/backup-public.asc." in result.stdout


def test_a_file_is_read_as_compose_reads_it() -> None:
    entries = config_module().dotenv_entries

    assert entries("A=1\nNOTES='x\nB=2\n'\nC: 3\n") == [
        (["A=1"], ("A", "1")),
        (["NOTES='x", "B=2", "'"], ("NOTES", "'x\nB=2\n'")),
        (["C: 3"], ("C", "3")),
    ]


def test_a_line_is_read_as_compose_reads_it() -> None:
    dotenv_assignment = config_module().dotenv_assignment

    assert dotenv_assignment("DB_HOST: pgbouncer") == ("DB_HOST", "pgbouncer")
    assert dotenv_assignment("  export  DB_HOST=pgbouncer ") == ("DB_HOST", "pgbouncer")
    assert dotenv_assignment("DB_HOST:=x") == ("DB_HOST", "=x")
    assert dotenv_assignment("DB_HOST=pg: x") == ("DB_HOST", "pg: x")
    assert dotenv_assignment("URL: http://x") == ("URL", "http://x")
    for nothing in ("", "  ", "# DB_HOST=x", "DB_HOST", ": x", "=x"):
        assert dotenv_assignment(nothing) is None


@pytest.mark.parametrize(
    ("lines", "refused"),
    [
        pytest.param(["NOTES=${FSDN_UNSET_FOR_TEST:?required}"], ["NOTES"], id="unset"),
        pytest.param(['NOTES="${FSDN_UNSET_FOR_TEST?required}"'], ["NOTES"], id="quoted"),
        pytest.param(["A=", "NOTES=${A:?required}"], ["NOTES"], id="set empty"),
        pytest.param(["A=", "NOTES=${A?required}"], [], id="set empty, no colon"),
        pytest.param(["A=x", "NOTES=${A:?required}"], [], id="set before"),
        pytest.param(["NOTES=${A:?required}", "A=x"], ["NOTES"], id="set only after"),
        pytest.param(["NOTES='${FSDN_UNSET_FOR_TEST:?x}'"], [], id="single quotes"),
        pytest.param(["NOTES=$${FSDN_UNSET_FOR_TEST:?x}"], [], id="escaped"),
        pytest.param(["NOTES=${HOME:?x}"], [], id="from the shell"),
        # 12-18 review (Medium): A is B's value, empty, though its own form passes.
        pytest.param(
            ["B=", "A=${B?required}", "NOTES=${A:?required}"], ["NOTES"], id="through ?"
        ),
        pytest.param(["B=x", "A=${B:?required}", "NOTES=${A:?required}"], [], id="through :?"),
        pytest.param(
            ["A=${FSDN_UNSET_FOR_TEST?required}", "NOTES=${A:?required}"], ["A"], id="first"
        ),
        # 12-18 recheck (Medium): a message holding a ``$`` left A unresolved, and the
        # check of NOTES was skipped.
        pytest.param(
            ["B=", "A=${B?set $B}", "NOTES=${A:?required}"], ["NOTES"], id="message with $"
        ),
    ],
)
def test_a_setting_compose_refuses_the_file_for_is_found(lines, refused) -> None:
    """12-17 evening logic review (Medium): the reader resolved only the key asked
    for, and an installer run went on for a file Compose then refused."""
    module = config_module()
    assignments = module.dotenv_assignments("\n".join(lines) + "\n")

    assert module.refused_settings(assignments, {"HOME": "/root"}) == refused


@pytest.mark.parametrize(
    ("lines", "values"),
    [
        (["B=x", "A=${B:?required}"], {"B": "x", "A": "x"}),
        (["B=x", "A=${B?set $B first}"], {"B": "x", "A": "x"}),
        (["B=", "A=${B?set $$B}"], {"B": "", "A": ""}),
        (["B=x", "A=${B:-$C}"], {"B": "x", "A": None}),
        (["B=x", "A=${B?set ${C}}"], {"B": "x", "A": None}),
    ],
)
def test_a_required_name_resolves_to_its_value_whatever_its_message(lines, values) -> None:
    """12-18 recheck (Low): the ``:?`` cases above passed on the old resolver too,
    which skipped an unresolved value; the value itself is asserted here. A default
    holding a reference, and a nested ``${`` in a message, stay unresolved."""
    module = config_module()
    assignments = module.dotenv_assignments("\n".join(lines) + "\n")

    assert module.file_values(assignments, {}) == values


@pytest.mark.parametrize(
    ("line", "refused"),
    [
        ("NOTES=${FSDN_UNSET_FOR_TEST:?set it now}", "NOTES"),
        ("DB_HOST=${FSDN_UNSET_FOR_TEST:?set it now}", "DB_HOST"),
    ],
)
def test_an_upgrade_stops_before_changing_a_file_compose_refuses(installation, line, refused):
    """Gate 03 left a setting the upgrade does not read to Compose; Compose
    refuses the whole file for an error form whose name is unset, so the installer now
    stops on it too, naming the key and never the message."""
    path = _with(installation, "max", line)
    before = path.read_bytes()

    result = run(installation, "--tier", "max")

    assert result.returncode != 0
    assert refused in result.stderr and "not set" in result.stderr
    assert "set it now" not in result.stderr + result.stdout
    assert path.read_bytes() == before


def _tree(root, listed_by_git: bool) -> None:
    """A release unpacked under umask 077, with what an operator keeps beside it."""
    for name, mode in _TREE.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
        path.chmod(mode)
    for folder in ("backend/app", "backend", "docker/redis", "docker/ssl", "docker"):
        (root / folder).chmod(0o700)
    git = root / "bin/git"
    names = "".join(f"{name}\\0" for name in _TREE if name not in _NOT_IN_THE_RELEASE)
    git.write_text(f"#!/bin/sh\nprintf '{names}'\n" if listed_by_git else "#!/bin/sh\nexit 128\n")
    git.chmod(0o700)
    (root / "scripts/install_config.py").chmod(0o600)


_TREE = {
    "backend/app/url_secrets.py": 0o600,
    "docker/redis/redis-lite.conf": 0o600,
    "docker/redis/entrypoint.sh": 0o700,
    "docker/redis/hardened.conf": 0o640,
    "docker/ssl/privkey.pem": 0o600,
    "docker/ssl/.gitkeep": 0o600,
    "observability/prometheus/alerts.yml": 0o600,
    "backend/.env": 0o600,
    "backend/signing.key": 0o600,
}
_NOT_IN_THE_RELEASE = ("docker/ssl/privkey.pem", "backend/.env", "backend/signing.key")


def _modes(root) -> dict[str, int]:
    return {name: stat.S_IMODE((root / name).stat().st_mode) for name in _TREE}


@pytest.mark.parametrize("listed_by_git", [True, False])
def test_the_containers_can_read_a_release_unpacked_under_a_strict_umask(
    installation, listed_by_git
):
    """E1756: on a new machine Valkey could not open its settings, stopped again and again,
    and the installer said only that the stack did not start. Keys stay private."""
    _tree(installation, listed_by_git)

    first = run(installation)

    assert first.returncode == 0, first.stderr
    assert "can read them now" in first.stdout
    assert _modes(installation) == {
        **_TREE,
        "backend/app/url_secrets.py": 0o644,
        "docker/redis/redis-lite.conf": 0o644,
        "docker/redis/entrypoint.sh": 0o755,
        "docker/redis/hardened.conf": 0o644,
        # Prometheus runs as "nobody" and stops when it cannot read its alert rules.
        "observability/prometheus/alerts.yml": 0o644,
    }
    folders = {
        name: stat.S_IMODE((installation / name).stat().st_mode)
        for name in ("backend", "backend/app", "docker", "docker/redis", "docker/ssl")
    }
    assert folders.pop("docker/ssl") == 0o700 and set(folders.values()) == {0o755}
    assert stat.S_IMODE((installation / ".env.lite").stat().st_mode) == 0o600
    # Before the images are built: they copy the files with these rights.
    source = (installation / "install.sh").read_text()
    assert source.index("--open-release-files") < source.index(" build --pull")

    second = run(installation)
    assert second.returncode == 0, second.stderr
    assert "can read them now" not in second.stdout


def test_a_private_file_beside_a_release_of_an_ordinary_umask_stays_private(installation):
    """A downloaded archive has no list of its files. Everything in its folders that is not
    named like a key was opened, at every run: also what the operator had closed there."""
    _tree(installation, listed_by_git=False)
    (installation / "scripts/install_config.py").chmod(0o644)
    private = installation / "docker/rclone.conf"
    private.write_text("pass = x")
    private.chmod(0o600)

    result = run(installation)

    assert result.returncode == 0, result.stderr
    assert "can read them now" not in result.stdout
    assert stat.S_IMODE(private.stat().st_mode) == 0o600
    assert _modes(installation) == _TREE


def test_an_upgrade_that_has_the_run_pool_gains_the_result_pool(installation):
    """G03-6: an install pooled through the bundled PgBouncer from before results had a
    pool of their own (it has RUN_DB_NAME) gains RESULT_DB_NAME; an operator's own value,
    even empty, is kept."""
    assert run(installation, "--tier", "max").returncode == 0
    path = installation / ".env.max"
    lines = [
        line for line in path.read_text().splitlines() if not line.startswith("RESULT_DB_NAME=")
    ]
    path.write_text("\n".join(lines) + "\n")
    path.chmod(0o600)

    result = run(installation, "--tier", "max")

    assert result.returncode == 0, result.stderr
    assert values(path)["RESULT_DB_NAME"] == "freesdn_results"
    assert values(path)["RUN_DB_NAME"] == "freesdn_runs"
    assert "RESULT_DB_NAME" in result.stdout

    path.write_text(
        "\n".join(
            "RESULT_DB_NAME=" if line.startswith("RESULT_DB_NAME=") else line
            for line in path.read_text().splitlines()
        )
        + "\n"
    )
    path.chmod(0o600)
    assert run(installation, "--tier", "max").returncode == 0
    assert values(path)["RESULT_DB_NAME"] == ""
