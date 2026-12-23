# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device type longer than its column is refused as input (E603).

The column has 50 characters and the request took 64, so 51 to 64 ended in a database
error, a 500. A bulk target of that length could never match a device either.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from app.models.devices import Device
from app.models.enterprise import ConfigTemplate
from app.schemas.enterprise import BulkTarget, ConfigTemplateCreate, ConfigTemplateUpdate

_REQUESTS = [
    pytest.param(ConfigTemplateCreate, {"name": "t", "scope": "organization"}, id="create"),
    pytest.param(ConfigTemplateUpdate, {}, id="update"),
    pytest.param(BulkTarget, {"scope": "site"}, id="bulk target"),
]


@pytest.mark.parametrize(("schema", "rest"), _REQUESTS)
def test_the_limit_is_the_columns(schema: Any, rest: dict[str, Any]) -> None:
    """E603."""
    length = ConfigTemplate.__table__.c.device_type.type.length
    assert length == Device.__table__.c.device_type.type.length

    assert schema(device_type="x" * length, **rest).device_type == "x" * length
    with pytest.raises(ValidationError):
        schema(device_type="x" * (length + 1), **rest)
