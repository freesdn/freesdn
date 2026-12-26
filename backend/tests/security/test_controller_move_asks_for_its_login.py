# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Security gate S4: a controller's stored secret goes only to the address it was given for.

Verified (full-project security review, 2026-12-12): ``PATCH /controllers/{id}`` kept
the stored password, client secret or API token secret when the host, port or scheme
changed, and the next test or poll sent it to the new address. A site admin, who cannot
read the secret, could have it sent to a server they run. A move now needs the secret
again in the same request, and any other stored secret is dropped.
"""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import controllers as ctl
from app.core.crypto import decrypt_credential, encrypt_credential
from app.models.core import Controller
from app.schemas.core import ControllerUpdate

_SECRETS = ("password", "client_secret", "token_secret")


def _controller(controller_type: str = "omada", **config: str) -> Controller:
    stored = {"connection_mode": "local", "username": "admin"}
    for key, value in config.items():
        stored[key] = encrypt_credential(value) if key in _SECRETS else value
    return Controller(
        id=uuid4(),
        site_id=uuid4(),
        name="c",
        controller_type=controller_type,
        host="10.0.0.5",
        port=8043,
        use_ssl=True,
        verify_ssl=False,
        status="unknown",
        sync_enabled=True,
        sync_interval_seconds=300,
        is_active=True,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        config=stored,
    )


def _session(ctrl: Controller) -> MagicMock:
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=ctrl))
    )
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.refresh = AsyncMock()
    return session


async def _patch(ctrl: Controller, **fields) -> None:
    await ctl.update_controller(
        ctrl.id, ControllerUpdate(**fields), MagicMock(), _session(ctrl), confirm_public_host=False
    )


def _secret(ctrl: Controller, key: str) -> str | None:
    raw = (ctrl.config or {}).get(key)
    return decrypt_credential(raw) if raw else raw


@pytest.fixture(autouse=True)
def _superuser(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ctl, "is_unscoped_superuser", MagicMock(return_value=True))


@pytest.mark.parametrize(
    "move",
    [{"host": "10.0.0.9"}, {"port": 443}, {"use_ssl": False}],
    ids=["host", "port", "scheme"],
)
async def test_a_move_without_the_password_is_refused_and_changes_nothing(move):
    ctrl = _controller(password="kept")

    with pytest.raises(HTTPException) as exc:
        await _patch(ctrl, **move)

    assert exc.value.status_code == 409 and "password" in exc.value.detail
    assert (ctrl.host, ctrl.port, ctrl.use_ssl) == ("10.0.0.5", 8043, True)
    assert _secret(ctrl, "password") == "kept"


async def test_an_empty_password_is_not_a_new_one():
    ctrl = _controller(password="kept")

    with pytest.raises(HTTPException) as exc:
        await _patch(ctrl, host="10.0.0.9", password="")

    assert exc.value.status_code == 409 and ctrl.host == "10.0.0.5"


async def test_a_move_with_its_password_goes_through():
    ctrl = _controller(password="old")

    await _patch(ctrl, host="10.0.0.9", password="new")

    assert ctrl.host == "10.0.0.9" and _secret(ctrl, "password") == "new"


async def test_the_edit_form_saving_the_same_address_keeps_the_password():
    """EditControllerModal sends host, port and use_ssl on every save, without a password."""
    ctrl = _controller(password="kept")

    await _patch(ctrl, name="renamed", host="10.0.0.5", port=8043, use_ssl=True)

    assert ctrl.name == "renamed" and _secret(ctrl, "password") == "kept"


def test_the_same_host_in_another_spelling_is_not_a_move():
    ctrl = _controller()
    ctrl.host = "ctrl.lab.example"

    assert not ctl._endpoint_changed(ctrl, {"host": " CTRL.lab.example. "})
    assert ctl._endpoint_changed(ctrl, {"host": "ctrl2.lab.example"})


async def test_a_cloud_controller_needs_its_client_secret():
    ctrl = _controller(connection_mode="cloud", client_secret="cs")

    with pytest.raises(HTTPException) as exc:
        await _patch(ctrl, host="10.0.0.9")
    assert exc.value.status_code == 409 and "client_secret" in exc.value.detail

    await _patch(ctrl, host="10.0.0.9", client_secret="cs2")
    assert _secret(ctrl, "client_secret") == "cs2"


async def test_a_proxmox_token_controller_needs_its_token_and_can_rotate_it():
    ctrl = _controller("proxmox", token_id="user@pve!a", token_secret="tok")

    with pytest.raises(HTTPException) as exc:
        await _patch(ctrl, host="10.0.0.9", password="not-the-token")
    assert exc.value.status_code == 409 and "token_secret" in exc.value.detail

    await _patch(ctrl, host="10.0.0.9", token_id="user@pve!b", token_secret="tok2")
    assert ctrl.config["token_id"] == "user@pve!b" and _secret(ctrl, "token_secret") == "tok2"


async def test_a_proxmox_token_move_may_keep_the_stored_token_id():
    """The token id names the token (like a username); only its secret must come again."""
    ctrl = _controller("proxmox", token_id="user@pve!a", token_secret="tok")

    await _patch(ctrl, host="10.0.0.9", token_secret="tok2")

    assert ctrl.config["token_id"] == "user@pve!a" and _secret(ctrl, "token_secret") == "tok2"


async def test_a_move_drops_the_secrets_it_does_not_replace():
    """A secret left from another sign-in method never reaches the new address either."""
    ctrl = _controller(password="old", client_secret="from-cloud-mode")

    await _patch(ctrl, host="10.0.0.9", password="new")

    assert _secret(ctrl, "password") == "new"
    assert ctrl.config["client_secret"] is None


async def test_a_controller_without_a_stored_secret_moves_freely():
    ctrl = _controller()

    await _patch(ctrl, host="10.0.0.9")

    assert ctrl.host == "10.0.0.9"


async def test_without_a_move_a_null_or_empty_secret_still_changes_nothing():
    ctrl = _controller("proxmox", password="kept", token_id="user@pve!a", token_secret="tok")

    await _patch(ctrl, name="x", password=None, token_secret="")

    assert _secret(ctrl, "password") == "kept" and _secret(ctrl, "token_secret") == "tok"


async def test_renaming_a_controller_on_a_public_address_needs_no_confirmation():
    """the edit form sends the unchanged host on every
    save, and the public-address confirmation ran for it, so a rename was refused."""
    ctrl = _controller(password="kept")
    ctrl.host = "8.8.8.8"

    await _patch(ctrl, name="renamed", host="8.8.8.8", port=8043, use_ssl=True)

    assert ctrl.name == "renamed" and _secret(ctrl, "password") == "kept"


async def test_a_move_to_a_public_address_still_needs_its_confirmation():
    ctrl = _controller(password="old")

    with pytest.raises(HTTPException) as exc:
        await _patch(ctrl, host="8.8.8.8", password="new")

    assert exc.value.status_code == 409 and "PUBLIC" in exc.value.detail
    assert ctrl.host == "10.0.0.5"


async def test_a_switch_to_local_mode_on_a_public_host_still_needs_its_confirmation():
    ctrl = _controller(connection_mode="cloud", client_secret="cs")
    ctrl.host = "8.8.8.8"

    with pytest.raises(HTTPException) as exc:
        await _patch(ctrl, host="8.8.8.8", connection_mode="local", password="p")

    assert exc.value.status_code == 409 and "PUBLIC" in exc.value.detail


async def test_a_mode_only_switch_on_a_public_host_needs_its_confirmation():
    """a save sending only the mode skipped the check, so a
    cloud controller on a public host with a stored local password went local, and the
    next test sent that password to the public host unconfirmed."""
    ctrl = _controller(connection_mode="cloud", client_secret="cs", password="local")
    ctrl.host = "8.8.8.8"

    with pytest.raises(HTTPException) as exc:
        await _patch(ctrl, connection_mode="local")

    assert exc.value.status_code == 409 and "PUBLIC" in exc.value.detail
    assert ctrl.config["connection_mode"] == "cloud"


async def test_a_mode_only_switch_on_a_private_host_needs_none():
    ctrl = _controller(connection_mode="cloud", client_secret="cs", password="local")

    await _patch(ctrl, connection_mode="local")

    assert ctrl.config["connection_mode"] == "local"


async def test_a_proxmox_move_from_its_token_to_a_password_goes_through():
    """an empty token_id fell back to the stored one, so the
    move asked for the token secret although the save switched to the password."""
    ctrl = _controller("proxmox", token_id="user@pve!a", token_secret="tok")

    await _patch(ctrl, host="10.0.0.9", token_id="", password="pw")

    assert ctrl.host == "10.0.0.9" and ctrl.config["token_id"] == ""
    assert _secret(ctrl, "password") == "pw" and ctrl.config["token_secret"] is None
