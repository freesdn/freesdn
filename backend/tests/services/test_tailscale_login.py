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
import json
import os
import stat
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app.schemas.vpn import TailscaleAuthKeyLoginRequest, TailscaleInteractiveLoginRequest
from app.services.vpn_integration import TailscaleSetupService

KEY = "tskey-auth-kFAKE123CNTRL-0123456789abcdef"


def _capture(svc: TailscaleSetupService, monkeypatch, rc: int = 1) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    async def fake_run(*cmd: str, **kw: Any) -> tuple[int, str, str]:
        if cmd[1] == "debug":
            return 0, "{}", ""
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
        if cmd[1] == "debug":
            return 0, "{}", ""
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


# ── the Configure form (E323) ────────────────────────────────────────────────


def _node(svc: TailscaleSetupService, monkeypatch, prefs: str | None) -> list[tuple[str, ...]]:
    """A node with these preferences (None: they cannot be read). The ``set`` commands."""
    ran: list[tuple[str, ...]] = []

    async def fake_run(*cmd: str, **_kw: Any) -> tuple[int, str, str]:
        if cmd == ("tailscale", "debug", "prefs"):
            return (1, "", "no answer") if prefs is None else (0, prefs, "")
        ran.append(cmd)
        return 0, "", ""

    monkeypatch.setattr(svc, "_run_cmd", fake_run)
    return ran


EXIT_NODE = (
    '{"ControlURL": "https://controlplane.tailscale.com",'
    ' "AdvertiseRoutes": ["192.168.1.0/24", "0.0.0.0/0", "::/0"], "ShieldsUp": false}'
)
NO_EXIT_NODE = '{"AdvertiseRoutes": ["192.168.1.0/24"]}'


async def test_a_new_hostname_does_not_drop_a_running_exit_node(monkeypatch) -> None:
    """E323: the form starts the exit node's switch at off and sends it with every change,
    so a new hostname took the exit node away from everyone who used it."""
    svc = TailscaleSetupService()
    ran = _node(svc, monkeypatch, EXIT_NODE)

    result = await svc.configure(hostname="branch", advertise_exit_node=False)

    assert ran == [("tailscale", "set", "--hostname=branch")]
    assert result["success"] and "This node is still an exit node" in result["message"]
    assert "confirm_exit_node_off" not in result["message"]  # a person reads it


async def test_an_exit_node_is_left_alone_when_nothing_else_changes(monkeypatch) -> None:
    """E323."""
    svc = TailscaleSetupService()
    ran = _node(svc, monkeypatch, EXIT_NODE)

    result = await svc.configure(advertise_exit_node=False)

    assert ran == []
    assert result["success"] and "still an exit node" in result["message"]


async def test_an_exit_node_is_switched_off_when_that_is_confirmed(monkeypatch) -> None:
    """E323: ``advertise_exit_node=false`` used to be left out of the command and answered
    with success, so there was no way to switch one off."""
    import app.api.v1.endpoints.vpn as vpn_ep
    from app.schemas.vpn import TailscaleConfigureRequest

    svc = TailscaleSetupService()
    ran = _node(svc, monkeypatch, EXIT_NODE)
    monkeypatch.setattr(vpn_ep, "get_tailscale_setup", lambda: svc)
    monkeypatch.setattr(vpn_ep, "assert_can_change_org_wide", lambda _user: None)

    result = await vpn_ep.configure_tailscale(
        TailscaleConfigureRequest(advertise_exit_node=False, confirm_exit_node_off=True),
        user=SimpleNamespace(),
    )

    assert ran == [("tailscale", "set", "--advertise-exit-node=false")]
    assert (result.success, result.message) == (True, "Configuration applied.")


@pytest.mark.parametrize("prefs", [NO_EXIT_NODE, '{"AdvertiseRoutes": null}'])
async def test_a_node_that_is_no_exit_node_needs_no_confirmation(monkeypatch, prefs) -> None:
    """E323, the control."""
    svc = TailscaleSetupService()
    ran = _node(svc, monkeypatch, prefs)

    result = await svc.configure(hostname="branch", advertise_exit_node=False)

    assert ran == [("tailscale", "set", "--hostname=branch", "--advertise-exit-node=false")]
    assert result["message"] == "Configuration applied."


@pytest.mark.parametrize("prefs", [None, "not json", "[]"])
async def test_an_exit_node_that_cannot_be_read_is_not_switched_off(monkeypatch, prefs) -> None:
    """E323."""
    svc = TailscaleSetupService()
    ran = _node(svc, monkeypatch, prefs)

    result = await svc.configure(hostname="branch", advertise_exit_node=False)

    assert ran == [("tailscale", "set", "--hostname=branch")]
    assert result["success"] and "could not read whether" in result["message"]


@pytest.mark.parametrize(
    ("prefs", "shown"), [(EXIT_NODE, True), (NO_EXIT_NODE, False), (None, None)]
)
async def test_the_setup_status_says_whether_the_node_is_an_exit_node(
    monkeypatch, prefs, shown
) -> None:
    """E323: without it the page can neither show the switch as it is nor ask before it
    switches one off."""
    import app.api.v1.endpoints.vpn as vpn_ep

    svc = TailscaleSetupService()
    _node(svc, monkeypatch, prefs)
    status = {"state": "connected", "installed": True, "daemon_running": True}

    async def _status() -> dict[str, Any]:
        return dict(status)

    monkeypatch.setattr(svc, "get_setup_status", _status)
    monkeypatch.setattr(vpn_ep, "get_tailscale_setup", lambda: svc)

    reply = await vpn_ep.get_tailscale_setup_status(user=SimpleNamespace())
    assert reply.model_dump()["advertise_exit_node"] is shown

    status["daemon_running"] = False  # nobody to ask
    reply = await vpn_ep.get_tailscale_setup_status(user=SimpleNamespace())
    assert reply.model_dump()["advertise_exit_node"] is None


@pytest.mark.parametrize(
    ("asked", "sent"),
    [
        ({"advertise_exit_node": True}, "--advertise-exit-node=true"),
        ({"shields_up": False}, "--shields-up=false"),
    ],
)
async def test_the_other_switches_are_sent_as_asked(monkeypatch, asked, sent) -> None:
    """E323, the control."""
    svc = TailscaleSetupService()
    ran = _node(svc, monkeypatch, EXIT_NODE)

    assert (await svc.configure(**asked))["message"] == "Configuration applied."
    assert ran == [("tailscale", "set", sent)]


# ── a login keeps what the node has (E323) ───────────────────────────────────


@pytest.fixture(params=["auth-key", "browser"])
def login(request, monkeypatch) -> Any:
    """Log a node with these preferences in: the ``tailscale up`` it ran, and the reply."""
    import app.services.vpn_integration as vi

    svc = TailscaleSetupService()
    sleep = asyncio.sleep
    monkeypatch.setattr(vi.asyncio, "sleep", lambda s: sleep(s if s > 60 else 0))

    async def _status() -> dict[str, Any]:
        return {"state": "connected", "connected": True}

    monkeypatch.setattr(svc, "get_setup_status", _status)

    async def _login(prefs: str | None, **asked: Any) -> tuple[list[str], str]:
        ran = _node(svc, monkeypatch, prefs)
        if request.param == "auth-key":
            reply = await svc.login_with_authkey(auth_key=KEY, **asked)
        else:

            async def fake_exec(*cmd: str, **_kw: Any) -> _FakeProc:
                ran.append(cmd)
                return _FakeProc([b"https://login.tailscale.com/a/abc123\n"])

            monkeypatch.setattr(vi.asyncio, "create_subprocess_exec", fake_exec)
            earlier = set(vi._pending_login_tasks)
            reply = await svc.login_interactive(**asked)
            for task in vi._pending_login_tasks - earlier:
                task.cancel()
        assert reply["success"], reply
        (up,) = ran
        assert up[:3] == ("tailscale", "up", "--reset")
        return [flag for flag in up[3:] if not flag.startswith("--auth-key=")], reply["message"]

    return _login


async def test_a_login_keeps_a_running_exit_node(login) -> None:
    """E323: ``--reset`` put each of these back to its default, without a word."""
    flags, message = await login(
        '{"ControlURL": "https://controlplane.tailscale.com", "Hostname": "branch",'
        ' "AdvertiseRoutes": ["192.168.1.0/24", "0.0.0.0/0", "::/0"],'
        ' "ShieldsUp": true, "CorpDNS": false, "NoSNAT": true, "RouteAll": true}'
    )

    assert sorted(flags) == [
        "--accept-dns=false",
        "--accept-routes",
        "--advertise-exit-node",
        "--advertise-routes=192.168.1.0/24",
        "--hostname=branch",
        "--shields-up",
        "--snat-subnet-routes=false",
    ]
    assert "Kept from before: the name branch; " in message
    assert "being an exit node" in message


async def test_a_login_changes_what_it_names(login) -> None:
    """E323, the control."""
    flags, message = await login(
        '{"ControlURL": "https://controlplane.tailscale.com", "AdvertiseRoutes": null,'
        ' "Hostname": "branch", "CorpDNS": true}',
        hostname="office",
    )

    assert flags == ["--hostname=office", "--accept-routes"]
    assert "Kept" not in message


async def test_named_routes_replace_the_nodes_own(monkeypatch) -> None:
    """E323, the control: only the auth key form has routes."""
    svc = TailscaleSetupService()
    ran = _node(svc, monkeypatch, EXIT_NODE)
    monkeypatch.setattr(svc, "get_setup_status", None)  # not reached: the login fails

    async def fake_run(*cmd: str, **_kw: Any) -> tuple[int, str, str]:
        if cmd[1] == "debug":
            return 0, EXIT_NODE, ""
        ran.append(cmd)
        return 1, "", "refused"

    monkeypatch.setattr(svc, "_run_cmd", fake_run)
    await svc.login_with_authkey(auth_key=KEY, advertise_routes=["10.9.0.0/24"])
    await svc.login_with_authkey(auth_key=KEY, advertise_routes=[])

    routes = [[f for f in cmd if f.startswith("--advertise")] for cmd in ran]
    assert routes == [
        ["--advertise-routes=10.9.0.0/24", "--advertise-exit-node"],
        ["--advertise-exit-node"],
    ]


async def test_a_new_node_logs_in_as_before(login) -> None:
    """E323, the control: nothing was set, so nothing is said."""
    flags, message = await login(
        '{"AdvertiseRoutes": null, "Hostname": "", "ShieldsUp": false, "CorpDNS": true,'
        ' "NoSNAT": false, "RunSSH": false, "AdvertiseTags": null, "ExitNodeID": ""}'
    )

    assert flags == ["--accept-routes"]
    assert "Kept" not in message and "Not kept" not in message


async def test_a_login_says_when_it_could_not_read_the_node(login) -> None:
    """E323."""
    flags, message = await login(None)

    assert flags == ["--accept-routes"]
    assert "could not be read" in message and "exit node" in message


async def test_a_login_says_what_it_cannot_keep(login) -> None:
    """E323: tags and an exit node belong to one tailnet; repeated in another, they would
    make the login fail."""
    flags, message = await login(
        '{"ControlURL": "https://controlplane.tailscale.com",'
        ' "AdvertiseTags": ["tag:site"], "ExitNodeID": "nABC", "RunSSH": true}'
    )

    assert flags == ["--accept-routes"]
    assert message.endswith(
        "Not kept, set it again if this node needs it: its tags; the exit node it used; "
        "Tailscale SSH."
    )


@pytest.mark.parametrize(
    ("before", "asked", "same"),
    [
        ("https://login.tailscale.com", None, True),
        ("https://Headscale.example.com/", "https://headscale.example.com", True),
        ("https://headscale.example.com", None, False),
        ("https://controlplane.tailscale.com", "https://headscale.example.com", False),
        ("https://one.example.com", "https://two.example.com", False),
        ("", None, False),
    ],
    ids=["tailscale", "headscale", "to-tailscale", "to-headscale", "between-two", "not-known"],
)
async def test_another_control_server_gets_none_of_the_nodes_settings(
    login, before: str, asked: str | None, same: bool
) -> None:
    """E323: a login to somebody else's tailnet offered it this site's networks and an exit
    node, because the node had offered them to the last one."""
    prefs = {
        "ControlURL": before, "Hostname": "branch", "ShieldsUp": True, "CorpDNS": False,
        "NoSNAT": True, "AdvertiseRoutes": ["192.168.1.0/24", "0.0.0.0/0", "::/0"],
        "AdvertiseTags": ["tag:site"],
    }  # fmt: skip

    flags, message = await login(json.dumps(prefs), login_server=asked)

    names = ("--hostname", "--advertise", "--shields-up", "--accept-dns", "--snat")
    assert len([flag for flag in flags if flag.startswith(names)]) == (6 if same else 0)
    settings = "the name branch; the advertised routes 192.168.1.0/24; being an exit node; "
    assert (f"Kept from before: {settings}" in message) is same
    assert (f"Not carried over from there: {settings}" in message) is not same
    assert "its tags" in message


async def test_a_name_the_form_would_refuse_is_not_kept(login) -> None:
    """E323: it was set outside FreeSDN; the login repeated it unchecked."""
    prefs = {"ControlURL": "https://login.tailscale.com", "Hostname": "my_host.lan"}

    flags, message = await login(json.dumps(prefs))

    assert flags == ["--accept-routes"]
    assert "Not kept" in message
    assert "the name 'my_host.lan', which is not a valid host name" in message


# ── a browser login ends later (E303) ────────────────────────────────────────


@pytest.mark.parametrize(("rc", "told"), [(0, 1), (1, 0)], ids=["logged-in", "refused"])
async def test_a_finished_browser_login_is_told_once(monkeypatch, rc: int, told: int) -> None:
    """E303: the record is written when the node is up, not when the URL is shown."""
    import app.services.vpn_integration as vi

    done = asyncio.Event()

    class _Stderr(_FakeStderr):
        async def readline(self) -> bytes:
            return self._lines.pop(0) if self._lines else b""

    class _Proc(_FakeProc):
        def __init__(self) -> None:
            super().__init__([])
            self.stderr = _Stderr([b"https://login.tailscale.com/a/abc123\n"])

        async def wait(self) -> int:
            await done.wait()
            self.returncode = rc
            return rc

    async def fake_exec(*_cmd: str, **_kw: Any) -> _Proc:
        return _Proc()

    calls: list[bool] = []

    async def on_login() -> None:
        calls.append(True)

    monkeypatch.setattr(vi.asyncio, "create_subprocess_exec", fake_exec)
    earlier = set(vi._pending_login_tasks)
    result = await TailscaleSetupService().login_interactive(on_login=on_login)
    assert result["state"] == "awaiting_auth" and calls == []
    (task,) = vi._pending_login_tasks - earlier
    done.set()
    await asyncio.wait_for(task, timeout=5)

    assert len(calls) == told
