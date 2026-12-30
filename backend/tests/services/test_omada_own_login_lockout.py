# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1617: a staged change does not take the administrator away that FreeSDN signs in with.

MikroTik refused that for its own login (E258). On an Omada controller the account FreeSDN
signs in with could be deleted, renamed, given another password or another role, and only
another administrator, on the controller, could undo it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.omada.exceptions import OmadaUnsupportedEndpointError
from app.models.core import Controller, Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_omada_system import GatewaySystemService

OWN = {
    "id": "u-own",
    "name": "FreeSDN",
    "email": "a@example.org",
    "roleId": "admin",
    "privilege": {"all": True},
}
OTHER = {"id": "u-other", "name": "kim", "email": "k@example.org", "roleId": "admin"}

#: What cuts FreeSDN off.
LOCKS_OUT = [
    ("delete", {}),
    ("update", {"name": "somebody"}),
    # 6.3.0.111 refused the sign-in with the name in another case (lab, 2026-12-29).
    ("update", {"name": "freesdn"}),
    ("update", {"password": "test-new"}),
    ("update", {"roleId": "viewer"}),
    ("update", {"privilege": {"all": False}}),
    ("update", {"enable": False}),
    ("update", {"email": "b@example.org", "temporaryEnable": True}),
]


class _Omada:
    """FreeSDN signs in as ``freesdn``, which the controller has as ``FreeSDN``."""

    def __init__(self) -> None:
        self.config = SimpleNamespace(username="freesdn", password="test-now")
        self.sent: list[tuple[Any, ...]] = []
        self.says_who = True
        self.answers = True

    async def get_controller_admins(self) -> list[dict[str, Any]]:
        if not self.answers:
            raise AdapterConnectionError("no answer")
        return [dict(OTHER), dict(OWN)]

    async def get_own_account(self) -> dict[str, Any]:
        if not self.says_who:
            raise OmadaUnsupportedEndpointError("Unsupported request path.")
        return {"id": OWN["id"], "name": OWN["name"]}

    async def create_controller_admin(self, config: dict[str, Any]) -> dict[str, Any]:
        self.sent.append(("create", config))
        return {}

    async def update_controller_admin(self, user_id: str, config: dict[str, Any]) -> dict[str, Any]:
        self.sent.append(("update", user_id, config))
        return {}

    async def delete_controller_admin(self, user_id: str) -> dict[str, Any]:
        self.sent.append(("delete", user_id))
        return {}


@pytest.fixture
async def w(db_session: Any) -> Any:
    org = Organization(name="own login", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="omada", host="192.0.2.10", port=443
    )
    db_session.add(ctrl)
    await db_session.commit()
    svc: Any = GatewaySystemService(db_session)
    omada = _Omada()
    svc._get_client = AsyncMock(return_value=omada)
    return SimpleNamespace(db=db_session, org=org, ctrl=ctrl, svc=svc, omada=omada)


async def _apply(w: Any, operation: str, target: str | None, payload: dict[str, Any]) -> None:
    change = SimpleNamespace(
        controller_id=w.ctrl.id,
        organization_id=w.org.id,
        feature="system.admin",
        operation=operation,
        payload=payload,
        target_id=target,
    )
    await w.svc.build_applier(change)(change)


async def _stage(w: Any, operation: str, target: str | None, payload: dict[str, Any]) -> int:
    """The number of changes that wait afterwards."""
    await w.svc.stage_change(
        feature="system.admin",
        operation=operation,
        payload=payload,
        controller_id=w.ctrl.id,
        organization_id=w.org.id,
        site_id=None,
        target_id=target,
    )
    return len((await w.db.scalars(select(AdapterPendingChange))).all())


@pytest.mark.parametrize("says_who", [True, False], ids=["the controller says who", "by its name"])
@pytest.mark.parametrize(("operation", "payload"), LOCKS_OUT)
@pytest.mark.parametrize("step", [_stage, _apply])
async def test_freesdns_own_administrator_is_left_alone(
    w: Any, step: Any, operation: str, payload: dict[str, Any], says_who: bool
) -> None:
    """E1617: staged and applied, it went to the controller."""
    w.omada.says_who = says_who

    with pytest.raises(HTTPException) as refused:
        await step(w, operation, OWN["id"], payload)

    assert refused.value.status_code == 409
    assert "FreeSDN signs in to this controller as FreeSDN: " in refused.value.detail
    assert "Nothing was changed; give FreeSDN another administrator" in refused.value.detail
    assert "test-" not in refused.value.detail
    assert w.omada.sent == []
    assert (await w.db.scalars(select(AdapterPendingChange))).all() == []


@pytest.mark.parametrize("step", [_stage, _apply])
@pytest.mark.parametrize(
    ("operation", "target", "payload"),
    [
        ("update", "u-own", {"email": "b@example.org", "name": "FreeSDN", "roleId": "admin"}),
        ("update", "u-own", {"password": "test-now"}),
        ("update", "u-other", {"name": "sam", "password": "test-new", "roleId": "viewer"}),
        ("delete", "u-other", {}),
        ("create", None, {"name": "new", "password": "test-new"}),
    ],
    ids=["what it has already", "the password FreeSDN has", "another one", "delete", "create"],
)
async def test_any_other_change_of_an_administrator_goes_on(
    w: Any, step: Any, operation: str, target: str | None, payload: dict[str, Any]
) -> None:
    """E1617: no more than that is refused."""
    waiting = await step(w, operation, target, payload)
    assert waiting == 1 if step is _stage else len(w.omada.sent) == 1


async def test_a_controller_that_does_not_answer_is_asked_again_when_it_is_applied(w: Any) -> None:
    """E1617: a change can be staged for one that is off; it is not applied unseen."""
    w.omada.answers = False
    assert await _stage(w, "delete", OWN["id"], {}) == 1
    with pytest.raises(AdapterConnectionError):
        await _apply(w, "delete", OWN["id"], {})
    assert w.omada.sent == []
