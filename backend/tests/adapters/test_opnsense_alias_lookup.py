# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OPNsense alias removal by name believes only a listing read whole (G10-8, S12).

A distribution's rollback removes the alias it made by name. When the alias listing
failed, the removal found no uuid and answered "already absent": the rollback
finished with the alias still on the box.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError

UUID_A = "6c1b7b52-2f0e-4f5d-9a51-0c1d2e3f4a5b"
UUID_B = "7d2c8c63-3a1f-4a6e-8b62-1d2e3f4a5b6c"


def _listing(*rows: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    """An alias search as OPNsense answers it (the lab's recordings: page 1, a
    ``rowCount`` of the rows answered, and their ``total``)."""
    answer: dict[str, Any] = {
        "rows": list(rows),
        "rowCount": len(rows),
        "total": len(rows),
        "current": 1,
    }
    answer.update(overrides)
    return answer


def _box(listing: Any = None, *, raises: BaseException | None = None) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    api = MagicMock()
    api.get_aliases = AsyncMock(side_effect=raises) if raises else AsyncMock(return_value=listing)
    api.delete_alias = AsyncMock(return_value={"result": "deleted"})
    api.apply_alias_changes = AsyncMock(return_value={"status": "ok"})
    api.config_restore_point = AsyncMock(return_value=None)
    adapter._api = api
    return adapter


@pytest.mark.parametrize(
    "listing",
    [
        pytest.param(_listing({"uuid": UUID_B, "name": "cams2"}, total=2), id="short"),
        pytest.param({"total": 0, "current": 1, "rowCount": 0}, id="no rows"),
        pytest.param({"rows": [], "current": 1, "rowCount": 0}, id="no total"),
        pytest.param(_listing(current=2), id="another page"),
        pytest.param(_listing({"name": "cams"}), id="a row without its uuid"),
        pytest.param(_listing({"uuid": UUID_A}), id="a row without its name"),
        pytest.param(_listing(result="failed"), id="a verdict"),
        pytest.param(None, id="nothing"),
    ],
)
async def test_an_alias_listing_not_read_whole_is_no_absence(listing: Any) -> None:
    box = _box(listing)

    result = await box.delete_alias(name="cams")

    assert not result.success
    assert not (result.data or {}).get("already_absent")
    box._api.delete_alias.assert_not_awaited()
    box._api.apply_alias_changes.assert_not_awaited()


async def test_an_alias_listing_refused_is_no_absence() -> None:
    box = _box(raises=OPNsenseAPIError("refused", status_code=403))

    result = await box.delete_alias(name="cams")

    assert not result.success and not (result.data or {}).get("already_absent")
    box._api.delete_alias.assert_not_awaited()


async def test_an_alias_listing_lost_on_the_way_is_raised() -> None:
    box = _box(raises=AdapterConnectionError("timed out", adapter_id="opnsense"))

    with pytest.raises(AdapterConnectionError):
        await box.delete_alias(name="cams")
    box._api.delete_alias.assert_not_awaited()


async def test_an_alias_absent_from_a_whole_listing_is_already_absent() -> None:
    box = _box(_listing({"uuid": UUID_B, "name": "cams2"}))

    result = await box.delete_alias(name="cams")

    assert result.success and result.data == {"name": "cams", "already_absent": True}
    box._api.get_aliases.assert_awaited_once_with("cams")
    box._api.delete_alias.assert_not_awaited()


async def test_the_alias_named_so_is_deleted_and_no_other() -> None:
    box = _box(_listing({"uuid": UUID_B, "name": "cams2"}, {"uuid": UUID_A, "name": "cams"}))

    result = await box.delete_alias(name="cams")

    assert result.success, result.error
    box._api.delete_alias.assert_awaited_once()
    assert box._api.delete_alias.await_args.args[0] == UUID_A
    box._api.apply_alias_changes.assert_awaited_once()


async def test_two_aliases_with_one_name_delete_nothing() -> None:
    box = _box(_listing({"uuid": UUID_A, "name": "cams"}, {"uuid": UUID_B, "name": "cams"}))

    result = await box.delete_alias(name="cams")

    assert not result.success and result.error_code == "AMBIGUOUS_ALIAS"
    box._api.delete_alias.assert_not_awaited()


@pytest.mark.parametrize(
    "answer",
    [{"result": "pending"}, {}, {"result": "deleted", "status": "failed"}],
    ids=["pending", "empty", "status-failed"],
)
async def test_an_alias_delete_opnsense_did_not_confirm_is_an_unknown_outcome(answer) -> None:
    """the alias delete took any answer as done; a
    rollback that removed an alias with ``{"result": "pending"}`` finished with it on
    the box. Only ``deleted`` says it is gone; anything else is an unknown outcome,
    never a refusal, and nothing is applied on top of it."""
    from app.adapters.base import OUTCOME_UNKNOWN

    box = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    box._api.config_restore_point = AsyncMock(return_value=None)  # type: ignore[method-assign]
    box._api.post = AsyncMock(return_value=answer)  # type: ignore[method-assign]
    box._api.apply_alias_changes = AsyncMock()  # type: ignore[method-assign]

    result = await box.delete_alias(uuid=UUID_A)

    assert result.success is False
    assert result.error_code == OUTCOME_UNKNOWN
    assert box._api.post.await_args.args[0] == f"/api/firewall/alias/delItem/{UUID_A}"
    box._api.apply_alias_changes.assert_not_awaited()


async def test_an_alias_delete_opnsense_confirmed_is_applied() -> None:
    box = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    box._api.config_restore_point = AsyncMock(return_value=None)  # type: ignore[method-assign]
    box._api.post = AsyncMock(return_value={"result": "deleted"})  # type: ignore[method-assign]
    box._api.apply_alias_changes = AsyncMock()  # type: ignore[method-assign]

    result = await box.delete_alias(uuid=UUID_A)

    assert result.success is True
    box._api.apply_alias_changes.assert_awaited_once()


@pytest.mark.parametrize("loaded", [{"status": "pending"}, {}, {"status": "failed"}])
async def test_an_alias_delete_opnsense_did_not_confirm_loading_is_an_unknown_outcome(
    loaded,
) -> None:
    """after a confirmed delete the answer to loading the
    aliases was not read, and the delete said done. Deleted from the configuration and
    not confirmed loaded is neither done nor refused."""
    from app.adapters.base import OUTCOME_UNKNOWN

    box = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    box._api.config_restore_point = AsyncMock(return_value=None)  # type: ignore[method-assign]
    box._api.post = AsyncMock(side_effect=[{"result": "deleted"}, loaded])  # type: ignore[method-assign]

    result = await box.delete_alias(uuid=UUID_A)

    assert result.success is False
    assert result.error_code == OUTCOME_UNKNOWN
    assert box._api.post.await_args.args[0] == "/api/firewall/alias/reconfigure"


@pytest.mark.parametrize("loaded", [{"status": "pending"}, {"status": "failed"}])
@pytest.mark.parametrize("write", ["create", "update"])
async def test_an_alias_write_opnsense_did_not_confirm_loading_is_an_unknown_outcome(
    write, loaded
) -> None:
    """The alias is saved and not confirmed loaded: before, it said done; a plain failure
    would say nothing was written. Neither: an unknown outcome."""
    from app.adapters.base import OUTCOME_UNKNOWN

    box = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    saved = AsyncMock(return_value={"result": "saved", "uuid": UUID_A})
    box._api.add_alias = saved  # type: ignore[method-assign]
    box._api.update_alias = saved  # type: ignore[method-assign]
    box._api.config_restore_point = AsyncMock(return_value=None)  # type: ignore[method-assign]
    box._api.post = AsyncMock(return_value=loaded)  # type: ignore[method-assign]
    box._api.get_aliases = AsyncMock(return_value={"rows": [], "total": 0, "rowCount": 0})  # type: ignore[method-assign]

    if write == "create":
        result = await box.create_alias(name="fsdn_hosts", members=["192.0.2.9"])
    else:
        result = await box.update_alias(UUID_A, {"name": "fsdn_hosts", "content": "192.0.2.9"})

    assert result.success is False
    assert result.error_code == OUTCOME_UNKNOWN
    assert box._api.post.await_args.args[0] == "/api/firewall/alias/reconfigure"
