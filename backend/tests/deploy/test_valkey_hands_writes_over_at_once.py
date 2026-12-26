# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1222: Valkey was killed for lack of memory on a slow disk, and confirmed jobs were gone.

With ``appendfsync everysec`` confirmed writes wait in Valkey's memory while a disk sync
runs, outside ``maxmemory``. The entrypoints now start it with ``no``, which hands every
write to the system before it is confirmed, and sync the log every second themselves.
These tests run the real scripts, with the programs they start replaced.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest


def _repo_root() -> pathlib.Path | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / "docker" / "redis" / "ha-entrypoint.sh").is_file():
            return parent
    return None


ROOT = _repo_root()

pytestmark = [
    pytest.mark.skipif(ROOT is None, reason="docker/ is not in this checkout"),
    pytest.mark.skipif(shutil.which("sh") is None, reason="no POSIX shell here"),
]


def _note_last_argument(root: pathlib.Path) -> str:
    """A program that notes its last argument."""
    return f'for last in "$@"; do :; done; printf "%s" "$last" > {root}/loop\n'


class Box:
    """The files and programs an entrypoint uses, all below one folder."""

    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.bin = root / "bin"
        self.data = root / "data"
        self.custom = root / "custom.conf"
        self.bin.mkdir()
        self.data.mkdir()
        self.custom.write_text("maxmemory 256mb\n", encoding="utf-8")
        self.program(
            "server",
            f'printf "%s\\n" "$@" > {root}/started\necho "${{REDIS_PASSWORD-none}}" > {root}/env\n',
        )
        self.program("chown", "exit 0\n")
        # The loop starts through setpriv: note what it would run, and end.
        self.program("setpriv", _note_last_argument(root))

    def program(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def start(self, script: str, *arguments: str) -> list[str]:
        """Run one of the scripts and give back what it starts Valkey with."""
        assert ROOT is not None
        text = (ROOT / "docker" / "redis" / script).read_text(encoding="utf-8")
        for real, here in {
            "/usr/local/bin/docker-entrypoint.sh": str(self.bin / "server"),
            "/usr/local/etc/valkey/valkey-custom.conf": str(self.custom),
            "/tmp/freesdn-valkey-auth.conf": str(self.root / "auth.conf"),
            "/data": str(self.data),
        }.items():
            text = text.replace(real, here)
        copy = self.root / script
        copy.write_text(text, encoding="utf-8")
        for old in ("started", "loop"):
            (self.root / old).unlink(missing_ok=True)
        done = subprocess.run(
            ["sh", str(copy), *arguments],
            env={
                "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                "REDIS_PASSWORD": "not-a-real-one",
                "HA_NODE_IP": "192.0.2.10",
                "HA_PRIMARY_IP": "192.0.2.10",
            },
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        return (self.root / "started").read_text(encoding="utf-8").splitlines()

    def loop(self) -> str | None:
        """The loop that syncs the log; it is started in the background."""
        path = self.root / "loop"
        for _ in range(100):
            if path.is_file() and path.read_text(encoding="utf-8"):
                return path.read_text(encoding="utf-8")
            subprocess.run(["sleep", "0.02"], check=True)
        return None


@pytest.fixture
def box(tmp_path: pathlib.Path) -> Box:
    return Box(tmp_path)


def _option(arguments: list[str], name: str) -> list[str]:
    return [arguments[i + 1] for i, value in enumerate(arguments) if value == name]


def test_the_standalone_valkey_hands_writes_over_and_the_log_is_synced(box: Box) -> None:
    started = box.start("standalone-entrypoint.sh", str(box.custom), "--appendonly", "yes")
    assert started[:2] == ["valkey-server", str(box.custom)]
    assert _option(started, "--appendonly") == ["yes"]
    assert _option(started, "--appendfsync") == ["no"]
    assert _option(started, "--include") == [str(box.root / "auth.conf")]
    assert "sync -d" in (box.loop() or "")


@pytest.mark.parametrize(
    "line",
    [
        "appendfsync always",
        '  appendfsync   "always"',
        "AppendFsync ALWAYS",
        "appendfsync 'always'",
        "appendfsync\talways\r",
    ],
)
def test_an_operators_own_setting_stays(box: Box, line: str) -> None:
    box.custom.write_text(f"# appendfsync no\n{line}\nmaxmemory 256mb\n", encoding="utf-8")
    started = box.start("standalone-entrypoint.sh", str(box.custom))
    assert _option(started, "--appendfsync") == ["always"]
    assert box.loop() is None  # Valkey syncs by itself.
    assert _option(box.start("ha-entrypoint.sh", "primary"), "--appendfsync") == ["always"]


def test_an_argument_of_the_operators_own_stays(box: Box) -> None:
    started = box.start("standalone-entrypoint.sh", str(box.custom), "--appendfsync", "always")
    assert _option(started, "--appendfsync") == ["always"]
    assert box.loop() is None


def test_always_in_the_saved_file_of_a_data_node_stays(box: Box) -> None:
    box.start("ha-entrypoint.sh", "primary")
    saved = box.data / "ha" / "primary.conf"
    text = saved.read_text(encoding="utf-8").replace("appendfsync no", "appendfsync always")
    saved.write_text(text, encoding="utf-8")
    assert _option(box.start("ha-entrypoint.sh", "primary"), "--appendfsync") == ["always"]
    assert box.loop() is None


def test_a_commented_setting_is_no_setting(box: Box) -> None:
    box.custom.write_text("# appendfsync always\nmaxmemory 256mb\n", encoding="utf-8")
    started = box.start("standalone-entrypoint.sh", str(box.custom))
    assert _option(started, "--appendfsync") == ["no"]


@pytest.mark.parametrize("role", ["primary", "replica"])
def test_an_existing_data_node_gets_it_too(box: Box, role: str) -> None:
    """Its configuration was written once, by an older version, and is never replaced."""
    box.start("ha-entrypoint.sh", role)
    saved = box.data / "ha" / f"{role}.conf"
    old = saved.read_text(encoding="utf-8").replace("appendfsync no", "appendfsync everysec")
    assert "appendfsync everysec" in old
    saved.write_text(old, encoding="utf-8")

    started = box.start("ha-entrypoint.sh", role)

    assert started[:2] == ["valkey-server", str(saved)]
    assert _option(started, "--appendfsync") == ["no"]
    assert saved.read_text(encoding="utf-8") == old
    assert "sync -d" in (box.loop() or "")


def test_a_sentinel_has_no_log_to_sync(box: Box) -> None:
    started = box.start("ha-entrypoint.sh", "sentinel")
    assert started[-1] == "--sentinel"
    assert "--appendfsync" not in started
    assert box.loop() is None


def test_the_loop_syncs_the_log_and_survives_what_goes_wrong(box: Box) -> None:
    box.start("standalone-entrypoint.sh", str(box.custom))
    loop = box.loop()
    assert loop is not None
    # Three rounds: no folder yet, a sync that fails, a sync that works.
    box.program(
        "sleep",
        f'echo x >> {box.root}/rounds; n=$(wc -l < {box.root}/rounds)\n'
        f"if [ $n -eq 2 ]; then mkdir {box.data}/appendonlydir; "
        f"touch {box.data}/appendonlydir/a.1.base.rdb {box.data}/appendonlydir/a.1.incr.aof; fi\n"
        "[ $n -le 3 ]\n",
    )
    box.program("sync", f'echo "$@" >> {box.root}/synced; [ $(wc -l < {box.root}/synced) -gt 1 ]\n')
    subprocess.run(
        ["sh", "-c", loop],
        env={"PATH": f"{box.bin}{os.pathsep}{os.environ['PATH']}"},
        timeout=20,
        check=False,
    )
    synced = (box.root / "synced").read_text(encoding="utf-8").splitlines()
    assert synced == [f"-d {box.data}/appendonlydir/a.1.incr.aof"] * 2


@pytest.mark.parametrize(
    ("script", "arguments"),
    [("standalone-entrypoint.sh", ["custom"]), ("ha-entrypoint.sh", ["primary"])],
)
def test_after_a_failed_sync_valkey_syncs_by_itself_for_a_while(
    box: Box, script: str, arguments: list[str]
) -> None:
    """E1256: Valkey does not see the error of a sync from outside and went on confirming
    writes the disk did not keep; only the container's log said so. With its own "everysec"
    it refuses them, and goes on with that until its log is written anew (Valkey 9.1)."""
    note_auth = f'printf %s "$REDISCLI_AUTH" > {box.root}/auth\n'
    box.program("setpriv", note_auth + _note_last_argument(box.root))
    box.start(script, *[str(box.custom) if a == "custom" else a for a in arguments])
    loop = box.loop()
    assert loop is not None
    assert (box.root / "auth").read_text(encoding="utf-8") == "not-a-real-one"
    assert (box.root / "env").read_text(encoding="utf-8") == "none\n"
    (box.data / "appendonlydir").mkdir()
    (box.data / "appendonlydir" / "a.1.incr.aof").touch()
    box.program(
        "sleep", f"echo x >> {box.root}/rounds; [ $(wc -l < {box.root}/rounds) -le 30 ]\n"
    )
    # The second and the fourth sync fail; Valkey does not answer the first call.
    box.program(
        "sync",
        f"echo x >> {box.root}/synced; n=$(wc -l < {box.root}/synced)\n"
        "[ $n -ne 2 ] && [ $n -ne 4 ]\n",
    )
    box.program(
        "valkey-cli",
        f'echo "$(wc -l < {box.root}/synced) $*" >> {box.root}/told\n'
        f"if [ $(wc -l < {box.root}/told) -eq 1 ]; then echo refused; exit 1; fi\n"
        f'if [ "$1" != info ]; then echo OK; exit; fi\n'
        f"grep -q bgrewriteaof {box.root}/told && echo aof_last_write_status:ok"
        " || echo aof_last_write_status:err\n",
    )
    subprocess.run(
        ["sh", "-c", loop],
        env={"PATH": f"{box.bin}{os.pathsep}{os.environ['PATH']}"},
        timeout=20,
        check=False,
    )
    told = [
        line.split(maxsplit=1)
        for line in (box.root / "told").read_text(encoding="utf-8").splitlines()
    ]
    everysec, no = "config set appendfsync everysec", "config set appendfsync no"
    assert told == [
        ["2", everysec],
        ["3", everysec],
        ["14", "info persistence"],
        ["14", "bgrewriteaof"],
        ["24", "info persistence"],
        ["24", no],
    ]


def test_no_compose_file_sets_it_beside_the_entrypoints() -> None:
    """There it would win over the operator's own setting."""
    assert ROOT is not None
    for path in ROOT.glob("docker-compose*.yml"):
        assert "--appendfsync" not in path.read_text(encoding="utf-8"), path.name
