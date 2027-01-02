# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Firewall page's rule book is read-only since 27.01 (project decision, 2026-12-08).

Its rules are FreeSDN's own records: nothing ever sent them to a gateway. Step one of
two: creating, changing, reordering and deleting answer 410 with the reason, the reads
stay, and backup and restore keep carrying the records (``backup.py``). A later release
removes the rule book with an upgrade path.
"""

from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute

from app.modules.firewall import api

WRITES = [
    ("POST", "/rules"),
    ("PATCH", "/rules/{rule_id}"),
    ("DELETE", "/rules/{rule_id}"),
    ("POST", "/rules/reorder"),
]


def _route(method: str, path: str) -> APIRoute:
    for route in api.router.routes:
        if isinstance(route, APIRoute) and route.path == path and method in route.methods:
            return route
    raise AssertionError(f"{method} {path} is gone from the router")


@pytest.mark.parametrize(("method", "path"), WRITES)
def test_every_rule_book_write_is_marked_retired(method: str, path: str) -> None:
    route = _route(method, path)
    assert route.deprecated is True
    assert route.status_code == 410
    # It takes no rule, so no body can make it do anything.
    assert route.body_field is None
    # Still behind the permission, so nobody else learns more than a 403.
    names = [d.call.__qualname__ for d in route.dependant.dependencies if d.call]
    assert any("require_permissions" in n for n in names), names


@pytest.mark.parametrize(
    "call",
    [
        lambda user: api.create_rule(current_user=user),
        lambda user: api.update_rule(rule_id=uuid4(), current_user=user),
        lambda user: api.delete_rule(rule_id=uuid4(), current_user=user),
        lambda user: api.reorder_rules(current_user=user),
    ],
    ids=["create", "update", "delete", "reorder"],
)
async def test_every_rule_book_write_answers_410_with_the_reason(call) -> None:
    with pytest.raises(HTTPException) as caught:
        await call(MagicMock())
    assert caught.value.status_code == 410
    assert caught.value.detail == api.RULE_BOOK_READ_ONLY
    assert "never sent to any gateway" in caught.value.detail
    assert "—" not in caught.value.detail  # no em dash in shown copy


@pytest.mark.parametrize("path", ["/rules", "/rules/{rule_id}"])
def test_the_rule_book_stays_readable(path: str) -> None:
    route = _route("GET", path)
    assert not route.deprecated
    assert route.status_code in (None, 200)


def test_backup_and_restore_still_carry_the_records() -> None:
    from app.modules.firewall import backup

    source = backup.__file__
    with open(source, encoding="utf-8") as handle:
        text = handle.read()
    assert "FirewallRule" in text and "firewall.rules" in text
