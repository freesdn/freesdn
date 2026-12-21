# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A RADIUS server write that names a field FreeSDN does not take is refused.

The 802.1X read shows a controller's own field names; a client that sent a server back
with them (``radiusPassword``, ``sharedSecret``) had them dropped by the write model,
whose ``secret`` then defaulted to empty, and an empty RADIUS secret was written
(Omada alert-monitor, Medium). Unknown fields are now a 422.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.api.v1.endpoints.controllers import RadiusConfigUpdate, RadiusServerIn


@pytest.mark.parametrize("name", ["radiusPassword", "sharedSecret", "password"])
def test_a_server_with_another_secret_name_is_refused(name) -> None:
    with pytest.raises(ValidationError):
        RadiusConfigUpdate.model_validate({"auth_server": {"ip": "10.0.0.5", name: "kept"}})


def test_an_unknown_top_level_field_is_refused() -> None:
    with pytest.raises(ValidationError):
        RadiusConfigUpdate.model_validate({"authServer": {"ip": "10.0.0.5", "secret": "s"}})


def test_the_fields_it_names_still_pass() -> None:
    config = RadiusConfigUpdate.model_validate(
        {"auth_server": {"ip": "10.0.0.5", "port": 1812, "secret": "s"}, "nas_id": "ap"}
    )
    assert config.auth_server == RadiusServerIn(ip="10.0.0.5", port=1812, secret="s")
