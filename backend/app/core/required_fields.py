# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Null in an edit, for a value a row always has; and a name that is blank.

The fields of an edit are optional, so that one can be left out. Null is something else: for
a column that takes none it was an error 500, and a JSON column stored it, after which every
read of the row failed (E1686).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any

from fastapi import HTTPException
from pydantic import AfterValidator, BeforeValidator
from sqlalchemy import inspect


def refuse_null(changes: Mapping[str, Any], model: type[Any], *also: str) -> None:
    """422 for a null in ``changes`` whose column of ``model`` always has a value.

    ``changes`` is what the request sent (``model_dump(exclude_unset=True)``). A null for a
    column that may be empty goes on emptying it. ``also``: fields that always have a value
    and are stored under another name.
    """
    columns = inspect(model).columns
    refused = [
        name
        for name, value in changes.items()
        if value is None and (name in also or (name in columns and not columns[name].nullable))
    ]
    if refused:
        raise HTTPException(
            status_code=422,
            detail=f"{', '.join(refused)} cannot be null; leave a field out to keep its value",
        )


def _filled(value: str) -> str:
    if not value.strip():
        raise ValueError("cannot be blank")
    return value


#: For a new row: a name that says something.
FilledText = Annotated[str, AfterValidator(_filled)]


def refuse_blank(changes: Mapping[str, Any], row: Any, *names: str) -> None:
    """422 for a blank text in ``changes`` under one of ``names``. One that ``row`` holds
    already may be sent along: the rest of an old row can still be edited."""
    refused = [
        name
        for name in names
        if isinstance(changes.get(name), str)
        and not changes[name].strip()
        and changes[name] != getattr(row, name)
    ]
    if refused:
        raise HTTPException(status_code=422, detail=f"{', '.join(refused)} cannot be blank")


#: For replies: a JSON value of a row that an edit before E1686 could set to null.
StoredDict = Annotated[dict[str, Any], BeforeValidator(lambda value: value or {})]
StoredList = Annotated[list[Any], BeforeValidator(lambda value: value or [])]
StoredTexts = Annotated[list[str], BeforeValidator(lambda value: value or [])]
