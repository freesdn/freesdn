# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""install.sh says when host users can read other users' process command lines.

Without ``hidepid`` on /proc, every shell user on the host can read the command
line of every process, those in FreeSDN's containers included. The installer
cannot change the host's mounts; it prints how to hide them, using
``scripts/check-proc-hidepid.sh``, which these tests feed sample mount tables.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
CHECK = ROOT / "scripts" / "check-proc-hidepid.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

_HOST = "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"


def _run(tmp_path: Path, table: str | None) -> subprocess.CompletedProcess[str]:
    mounts = tmp_path / "mounts"
    if table is not None:
        mounts.write_text(table, encoding="utf-8")
    return subprocess.run(
        ["bash", str(CHECK), str(mounts)], capture_output=True, text=True, timeout=10
    )


@pytest.mark.parametrize(
    "option",
    ["hidepid=1", "hidepid=2", "hidepid=4", "hidepid=noaccess", "hidepid=invisible",
     "hidepid=ptraceable"],
)
def test_a_hidden_proc_passes_quietly(tmp_path: Path, option: str) -> None:
    table = _HOST + f"proc /proc proc rw,nosuid,nodev,noexec,relatime,{option} 0 0\n"
    result = _run(tmp_path, table)
    assert (result.returncode, result.stdout) == (0, "")


@pytest.mark.parametrize("option", ["", ",hidepid=0", ",hidepid=off", ",gid=10"])
def test_a_visible_proc_says_how_to_hide_it(tmp_path: Path, option: str) -> None:
    table = _HOST + f"proc /proc proc rw,nosuid,nodev,noexec,relatime{option} 0 0\n"
    result = _run(tmp_path, table)
    assert result.returncode == 1
    assert "remount,hidepid=invisible /proc" in result.stdout
    assert "/etc/fstab" in result.stdout


def test_the_last_proc_mount_is_the_one_in_effect(tmp_path: Path) -> None:
    hidden = "proc /proc proc rw,relatime,hidepid=invisible 0 0\n"
    visible = "proc /proc proc rw,relatime 0 0\n"
    assert _run(tmp_path, visible + hidden).returncode == 0
    assert _run(tmp_path, hidden + visible).returncode == 1


@pytest.mark.parametrize("table", [None, _HOST, "proc /mnt/proc proc rw 0 0\n"])
def test_an_unknown_table_says_nothing(tmp_path: Path, table: str | None) -> None:
    result = _run(tmp_path, table)
    assert (result.returncode, result.stdout) == (2, "")


def test_install_sh_prints_the_note_at_the_end() -> None:
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    wiring = 'if ! $DEV; then\n    PROC_NOTE="$("$SCRIPT_DIR/scripts/check-proc-hidepid.sh"'
    # Not in dev installs; after the stack is up, with the other closing notes.
    assert wiring in install
    assert install.index(wiring) > install.index('ok "Stack started"')
