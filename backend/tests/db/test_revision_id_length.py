# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every Alembic revision id fits ``alembic_version.version_num`` (varchar(32)).

A longer id passes every check that reads the files and fails only when ``alembic
upgrade head`` stores it ("value too long for type character varying(32)"), which takes
every database test down with it (042 was first named with 37 characters, 2026-12-08).
No database needed: the ids are read from the scripts.
"""

from __future__ import annotations

from alembic.config import Config
from alembic.script import ScriptDirectory

from tests.db.conftest import BACKEND_ROOT

VERSION_NUM_LENGTH = 32


def test_every_revision_id_fits_the_version_table() -> None:
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    too_long = {
        script.revision: len(script.revision)
        for script in ScriptDirectory.from_config(config).walk_revisions()
        if len(script.revision) > VERSION_NUM_LENGTH
    }
    assert too_long == {}
