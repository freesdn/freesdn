# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A schedule's count limit never deletes its newest complete archive.

Gate 01 of the baseline review (2026-12-12): with ``max_backups=1`` tonight's
partial archive (a module failed to collect) deleted yesterday's complete one.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

from app.services.backup_retention import backups_to_prune


def _rows(*kinds: str) -> list[SimpleNamespace]:
    """Archives newest first: "c" complete, "p" partial, "o" recorded before 27.01, "d" one
    that was complete until a delete of its file got no answer."""
    omitted = {"c": [], "p": ["voip"], "o": None, "d": []}
    return [
        SimpleNamespace(
            id=uuid4(),
            omitted_contributors=omitted[k],
            metadata_json={"delete_unanswered": True} if k == "d" else {},
        )
        for k in kinds
    ]


def test_a_partial_archive_does_not_replace_the_last_complete_one() -> None:
    rows = _rows("p", "c")
    assert backups_to_prune(rows, max_backups=1) == []


def test_an_archive_whose_delete_got_no_answer_does_not_replace_it_either() -> None:
    rows = _rows("p", "d", "c")
    assert backups_to_prune(rows, max_backups=1) == [rows[1].id]


def test_it_stays_while_there_is_no_other_complete_one() -> None:
    """The delete may never have happened: then its file is the last complete copy."""
    rows = _rows("p", "d", "d")
    assert backups_to_prune(rows, max_backups=1) == [rows[2].id]
    rows = _rows("p", "p", "d", "o")
    assert backups_to_prune(rows, max_backups=1) == [rows[1].id]


def test_it_takes_no_place_of_the_limit_and_goes_in_the_end() -> None:
    rows = _rows("d", "c", "c", "c")
    assert backups_to_prune(rows, max_backups=3) == []
    rows = _rows("c", "d", "c", "c", "c")
    assert backups_to_prune(rows, max_backups=3) == [rows[4].id]
    rows = _rows("c", "c", "c", "d", "c")
    assert backups_to_prune(rows, max_backups=3) == [rows[4].id, rows[3].id]


def test_a_new_complete_archive_lets_the_older_ones_go_oldest_first() -> None:
    rows = _rows("c", "p", "c")
    assert backups_to_prune(rows, max_backups=1) == [rows[2].id, rows[1].id]


def test_only_the_newest_complete_one_is_kept_beyond_the_limit() -> None:
    rows = _rows("p", "p", "c", "c", "p")
    assert backups_to_prune(rows, max_backups=2) == [rows[4].id, rows[3].id]


def test_without_any_complete_archive_the_limit_applies_as_before() -> None:
    rows = _rows("p", "p", "p")
    assert backups_to_prune(rows, max_backups=2) == [rows[2].id]


def test_within_the_limit_nothing_goes() -> None:
    assert backups_to_prune(_rows("c", "p"), max_backups=5) == []
    assert backups_to_prune(_rows("c"), max_backups=0) == []


def test_older_archives_stay_until_there_is_a_complete_one() -> None:
    # The logic review's case: an older genuine archive, a newer core-only one a worker child
    # stored as complete, then a partial one, with max_backups=2
    rows = _rows("p", "o", "o")
    assert backups_to_prune(rows, max_backups=2) == []
    rows = _rows("c", "p", "o", "o")
    assert backups_to_prune(rows, max_backups=2) == [rows[3].id, rows[2].id]
