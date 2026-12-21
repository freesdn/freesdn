# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A site's timezone must be a real IANA zone when it is set (lab, 2026-12-10).

The Sites form takes free text; ``Mars/Base`` was saved and every reader quietly
used UTC instead. A row saved before the check must still read.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.core import SiteCreate, SiteResponse, SiteUpdate


@pytest.mark.parametrize("zone", ["Mars/Base", "", "GMT+25", "Europe/Londn"])
def test_create_and_edit_refuse_a_zone_that_does_not_exist(zone):
    with pytest.raises(ValidationError, match="IANA timezone"):
        SiteCreate(name="Branch", slug="branch", timezone=zone)
    with pytest.raises(ValidationError, match="IANA timezone"):
        SiteUpdate(timezone=zone)


@pytest.mark.parametrize("zone", ["UTC", "Europe/London", "America/New_York", "Asia/Kolkata"])
def test_real_zones_are_kept(zone):
    assert SiteCreate(name="Branch", slug="branch", timezone=zone).timezone == zone
    assert SiteUpdate(timezone=zone).timezone == zone


def test_an_edit_without_a_timezone_leaves_it_alone():
    assert SiteUpdate(name="Renamed").timezone is None
    assert SiteCreate(name="Branch", slug="branch").timezone == "UTC"


def test_a_row_saved_before_the_check_still_reads():
    now = datetime.now(UTC)
    row = SiteResponse.model_validate(
        {
            "id": uuid4(),
            "organization_id": uuid4(),
            "name": "Old",
            "slug": "old",
            "timezone": "Mars/Base",
            "is_active": True,
            "settings": {},
            "created_at": now,
            "updated_at": now,
        }
    )
    assert row.timezone == "Mars/Base"
