"""Run the shipped installer while replacing Docker, never a customer stack."""

from __future__ import annotations

import importlib.util
import os
import shutil
import stat
import subprocess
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
    binary = tmp_path / "bin"
    binary.mkdir()
    docker = binary / "docker"
    docker.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_CALLS"\n')
    docker.chmod(0o700)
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
    main pool. Checked against Docker Compose v5.8.1 on fsdn-build."""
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
    Docker Compose v5.8.1 on fsdn-build."""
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
    quote. Checked against Docker Compose v5.8.1 on fsdn-build."""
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
