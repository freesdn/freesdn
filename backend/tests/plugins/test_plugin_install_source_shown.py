# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Where a plugin came from is stored and shown without the address's credentials.

Security review 2026-12-12: ``installed_from`` kept the download address as given, a
login or a signed query (``?token=``, a storage signature) included, and every plugin
read returned it to organization administrators.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.api.v1.endpoints import plugins as plugin_routes
from app.plugins.loader import INSTALL_SOURCE_HIDDEN, shown_install_source


@pytest.mark.parametrize(
    ("given", "shown"),
    [
        (
            "https://downloads.example.org/p/thing-1.2.zip?token=s3cr3t&X-Amz-Signature=abc",
            "https://downloads.example.org/p/thing-1.2.zip",
        ),
        ("https://builder:hunter2@git.example.org/thing.zip", "https://git.example.org/thing.zip"),
        ("HTTPS://Example.org:8443/a.zip#frag", "https://example.org:8443/a.zip"),
        ("https://[2001:db8::7]/a.zip?sig=1", "https://[2001:db8::7]/a.zip"),
        ("marketplace:config-drift-guard", "marketplace:config-drift-guard"),
        ("https://example.org/dl;password=hunter2/a.zip", INSTALL_SOURCE_HIDDEN),
        ("https://example.org:99999/a.zip", INSTALL_SOURCE_HIDDEN),
        (None, None),
        ("", None),
    ],
)
def test_an_install_address_keeps_only_where_it_points(
    given: str | None, shown: str | None
) -> None:
    assert shown_install_source(given) == shown


def test_a_row_stored_with_its_credentials_is_shown_without_them() -> None:
    """Rows written before the fix still hold the full address; the reply reduces it."""
    row = SimpleNamespace(
        plugin_id="thing",
        name="Thing",
        version="1.2",
        description=None,
        author=None,
        license=None,
        homepage=None,
        plugin_dir="/plugins/thing",
        manifest_cache={},
        installed_from="https://u:p@downloads.example.org/thing.zip?token=s3cr3t",
        is_active=True,
        status="installed",
    )
    detail = plugin_routes._serialize_plugin(row, None)  # type: ignore[arg-type]
    assert detail.installed_from == "https://downloads.example.org/thing.zip"
    assert "s3cr3t" not in detail.model_dump_json()
