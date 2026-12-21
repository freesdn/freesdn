# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN's own Tailscale login: the auth key reaches the CLI, and a self-hosted
control server (Headscale) can be named.

Until 2026-12-09 ``login_with_authkey`` put the key in ``TS_AUTHKEY`` for ``tailscale up``.
The CLI never reads that variable (tailscale 1.104.5: only containerboot and pgproxy
do; ``tailscale up`` takes the key from ``--auth-key``, which also accepts
``file:<path>``), so the key was ignored: a node already logged in stayed on its old
login and reported success, a new one waited for a browser login and timed out.
"""

from __future__ import annotations

import asyncio
import os
import stat
from typing import Any

import pytest
from pydantic import ValidationError

from app.schemas.vpn import TailscaleAuthKeyLoginRequest, TailscaleInteractiveLoginRequest
from app.services.vpn_integration import TailscaleSetupService

KEY = "tskey-auth-kFAKE123CNTRL-0123456789abcdef"


def _capture(svc: TailscaleSetupService, monkeypatch, rc: int = 1) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    async def fake_run(*cmd: str, **kw: Any) -> tuple[int, str, str]:
        seen["cmd"], seen["kw"] = cmd, kw
        flag = next(c for c in cmd if c.startswith("--auth-key="))
        path = flag.removeprefix("--auth-key=file:")
        seen["path"] = path
        with open(path, encoding="utf-8") as fh:
            seen["content"] = fh.read()
        seen["mode"] = stat.S_IMODE(os.stat(path).st_mode)
        return rc, "", "stop"  # rc != 0 returns before get_setup_status

    monkeypatch.setattr(svc, "_run_cmd", fake_run)
    return seen


async def test_the_key_reaches_the_cli_through_a_private_file(monkeypatch) -> None:
    svc = TailscaleSetupService()
    seen = _capture(svc, monkeypatch)
    await svc.login_with_authkey(auth_key=KEY)

    assert seen["content"] == KEY and seen["mode"] == 0o600
    assert not os.path.exists(seen["path"])  # removed when the call returned
    assert not any(KEY in c for c in seen["cmd"])  # never in the process list
    assert "env" not in seen["kw"]  # nothing relies on TS_AUTHKEY any more
    assert seen["cmd"][:3] == ("tailscale", "up", "--reset")


async def test_the_key_file_is_removed_when_the_cli_fails(monkeypatch) -> None:
    svc = TailscaleSetupService()
    seen: dict[str, str] = {}

    async def boom(*cmd: str, **kw: Any) -> tuple[int, str, str]:
        seen["path"] = next(c for c in cmd if c.startswith("--auth-key=")).split("file:", 1)[1]
        raise RuntimeError("tailscale went away")

    monkeypatch.setattr(svc, "_run_cmd", boom)
    with pytest.raises(RuntimeError):
        await svc.login_with_authkey(auth_key=KEY)
    assert not os.path.exists(seen["path"])


async def test_a_login_server_logs_in_there_again(monkeypatch) -> None:
    svc = TailscaleSetupService()
    seen = _capture(svc, monkeypatch)
    await svc.login_with_authkey(auth_key=KEY, login_server="https://hs.lab.example:8443")
    assert "--login-server=https://hs.lab.example:8443" in seen["cmd"]
    assert "--force-reauth" in seen["cmd"]

    await svc.login_with_authkey(auth_key=KEY)
    assert not any(c.startswith(("--login-server", "--force-reauth")) for c in seen["cmd"])


class _FakeStderr:
    def __init__(self, lines: list[bytes]) -> None:
        self._lines = list(lines)

    async def readline(self) -> bytes:
        if self._lines:
            return self._lines.pop(0)
        await asyncio.sleep(3600)  # `tailscale up` blocks until the browser login
        return b""


class _FakeProc:
    def __init__(self, lines: list[bytes]) -> None:
        self.stderr = _FakeStderr(lines)
        self.returncode: int | None = None

    async def wait(self) -> int:
        await asyncio.sleep(3600)
        return 0

    def kill(self) -> None:
        self.returncode = -9


async def test_an_interactive_headscale_login_gives_its_http_url(monkeypatch) -> None:
    """Headscale in a lab often answers on plain http; the URL was looked for as
    https:// only."""
    import app.services.vpn_integration as vi

    started: dict[str, Any] = {}

    async def fake_exec(*cmd: str, **kw: Any) -> _FakeProc:
        started["cmd"] = cmd
        return _FakeProc(
            [b"\n", b"To authenticate, visit:\n", b"\thttp://hs.lab:8080/register/abc123\n"]
        )

    monkeypatch.setattr(vi.asyncio, "create_subprocess_exec", fake_exec)
    svc = TailscaleSetupService()
    result = await svc.login_interactive(login_server="http://hs.lab:8080")
    try:
        assert result["login_url"] == "http://hs.lab:8080/register/abc123"
        assert result["state"] == "awaiting_auth"
        assert "--login-server=http://hs.lab:8080" in started["cmd"]
    finally:
        for task in list(vi._pending_login_tasks):
            task.cancel()


@pytest.mark.parametrize(
    "value",
    [
        "ftp://hs.example",
        "https://user:pw@hs.example",
        "https://hs.example/?x=1",
        "https://hs.example/#top",
        "hs.example",
        "https:// hs.example",
        "https://",
    ],
)
def test_a_login_server_must_be_a_plain_http_url(value: str) -> None:
    with pytest.raises(ValidationError, match="login_server"):
        TailscaleAuthKeyLoginRequest(auth_key=KEY, login_server=value)
    with pytest.raises(ValidationError, match="login_server"):
        TailscaleInteractiveLoginRequest(login_server=value)


def test_a_login_server_is_kept_without_its_last_slash() -> None:
    req = TailscaleAuthKeyLoginRequest(auth_key=KEY, login_server="https://hs.example:8443/")
    assert req.login_server == "https://hs.example:8443"
    assert TailscaleAuthKeyLoginRequest(auth_key=KEY, login_server="").login_server is None
    assert TailscaleInteractiveLoginRequest().login_server is None


@pytest.mark.parametrize("key", ["two words", "line\nbreak", " "])
def test_an_auth_key_has_no_spaces(key: str) -> None:
    with pytest.raises(ValidationError):
        TailscaleAuthKeyLoginRequest(auth_key=key)
