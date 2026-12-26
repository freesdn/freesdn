# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1479: the status a request gives a recorder or a camera is one the table takes.

Any text was accepted; the table's check refused it and the reply was a 500.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from app.modules.cameras.models import NVR, Camera
from app.modules.cameras.schemas import CameraUpdateRequest, NVRUpdateRequest
from app.modules.cameras.service import CameraService


@pytest.mark.parametrize("wrong", ["broken", "", "ONLINE", None])
@pytest.mark.parametrize("request_model", [NVRUpdateRequest, CameraUpdateRequest])
def test_a_status_the_table_refuses_is_refused_in_the_request(
    request_model: Any, wrong: str | None
) -> None:
    with pytest.raises(ValidationError, match="status"):
        request_model(status=wrong)


@pytest.mark.parametrize(
    ("request_model", "table"), [(NVRUpdateRequest, NVR), (CameraUpdateRequest, Camera)]
)
def test_every_status_of_the_table_is_taken(request_model: Any, table: Any) -> None:
    """The same list in three places: the request, the table's check and the service."""
    with pytest.raises(ValidationError):
        request_model(status="broken")
    known = CameraService._VALID_STATUSES
    (check,) = [
        str(c.sqltext)
        for c in table.__table__.constraints
        if str(getattr(c, "sqltext", "")).startswith("status")
    ]
    for status in known:
        assert f"'{status}'" in check
        assert request_model(status=status).model_dump(exclude_unset=True) == {"status": status}
    assert check.count("'") == 2 * len(known)
    assert request_model(name="gate").model_dump(exclude_unset=True) == {"name": "gate"}
