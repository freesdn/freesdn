# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A phone's PATCH refuses what it does not change, instead of answering 200 and dropping it.

Found on the 27.01 lab (2026-12-09): ``PATCH /voip/phones/{id}`` with ``pbx_id`` and
``extension_id`` answered 200, the service kept neither (only its own short list of
fields), and the SIP push then said the phone was not linked to an extension. The schema
offered seventeen fields; the service changed six of them. It now offers what it changes
(plus description and tags, plain labels it can keep), and a field that is changed
elsewhere is a 422 naming where (onboarding for the PBX and extension).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.modules.voip.schemas import PhoneUpdate
from app.modules.voip.service import VoIPService


@pytest.mark.parametrize(
    ("field", "value", "where"),
    [
        ("pbx_id", str(uuid4()), "onboarding"),
        ("extension_id", str(uuid4()), "onboarding"),
        ("config_template_id", str(uuid4()), "onboarding"),
        ("ip_address", "10.250.20.32", "connection test"),
        ("settings", {"web_password": "x"}, "credentials route"),
        ("lifecycle_state", "managed", "lifecycle actions"),
    ],
)
def test_a_field_changed_elsewhere_is_refused_with_where(
    field: str, value: Any, where: str
) -> None:
    with pytest.raises(ValidationError) as err:
        PhoneUpdate.model_validate({"name": "desk", field: value})
    assert field in str(err.value) and where in str(err.value)


def test_an_unknown_field_is_refused() -> None:
    with pytest.raises(ValidationError):
        PhoneUpdate.model_validate({"colour": "red"})


async def test_what_the_update_offers_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    phone = SimpleNamespace(
        id=uuid4(), name="old", description=None, tags=[], location=None, mac_address=None
    )

    class _DB:
        async def commit(self) -> None:
            return None

        async def refresh(self, *_a: Any) -> None:
            return None

    svc = VoIPService.__new__(VoIPService)
    svc.db = _DB()

    async def _phone(*_a: Any, **_k: Any) -> Any:
        return phone

    monkeypatch.setattr(svc, "get_phone_for_write", _phone, raising=False)
    body = PhoneUpdate.model_validate(
        {"name": "desk 7920", "description": "lab desk", "tags": ["lab"], "location": "rack"}
    )
    await svc.update_phone(phone.id, body.model_dump(exclude_unset=True))
    assert (phone.name, phone.description, phone.tags, phone.location) == (
        "desk 7920",
        "lab desk",
        ["lab"],
        "rack",
    )


def test_every_field_the_update_offers_is_one_the_service_keeps() -> None:
    from app.modules.voip.service import _PHONE_MUTABLE_FIELDS

    assert set(PhoneUpdate.model_fields) <= _PHONE_MUTABLE_FIELDS
