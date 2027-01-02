# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A large body, read by its route once it knows who sends it.

With ``File`` and ``Form`` parameters, and with a model, FastAPI parses the body before any
dependency runs, so anybody could have a file read (E1915). No route with a limit of its own
(``_LARGE_BODIES`` in ``core/middleware.py``) takes them any more. :func:`uploaded` is the way
to a route's file, :func:`large_json` the one to a model.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import shutil
import tempfile
from collections.abc import AsyncGenerator, Callable, Coroutine
from contextlib import aclosing
from typing import Annotated, Any, BinaryIO, cast

from fastapi import Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ValidationError
from python_multipart.multipart import parse_options_header
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import FormData, UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.url_secrets import reply_text
from app.db import get_session

logger = logging.getLogger(__name__)

#: What a form may hold besides its file: the boundaries and the other fields.
_FORM_ROOM = 1024 * 1024
#: Stays free on a volume that others write to as well.
_KEPT_FREE = 64 * 1024 * 1024


class _UploadVolumeParser(MultiPartParser):
    """Starlette's multipart parser, writing a file part to ``directory``.

    Starlette spools a file part to the temp directory, which in the API container is
    a tmpfs counted against its memory limit, so a large ISO ran it out of memory
    before the upload service copied it to the upload volume. The part's file is
    swapped for one on the volume as the part starts, before anything is written."""

    def __init__(self, *args: Any, directory: str | None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._directory = directory
        self._created: list[BinaryIO] = []

    def on_headers_finished(self) -> None:
        super().on_headers_finished()
        upload = self._current_part.file
        if upload is not None:
            spooled = upload.file
            upload.file = cast(
                BinaryIO,
                # One without a name goes with the process, however that ends.
                tempfile.NamedTemporaryFile(dir=self._directory, prefix="incoming-form-")
                if self._directory
                else tempfile.TemporaryFile(),
            )
            self._created.append(upload.file)
            self._files_to_close_on_error[-1] = upload.file  # type: ignore[call-overload]
            spooled.close()

    def discard(self) -> None:
        """Close, and so remove, every file this parser made."""
        for file in self._created:
            try:
                file.close()
            except OSError:
                logger.warning("could not remove an unfinished upload file", exc_info=True)


def _too_large(limit: int) -> HTTPException:
    return HTTPException(413, detail=f"File too large. Maximum size is {limit // 1024**2} MB")


async def _up_to(request: Request, limit: int | None) -> AsyncGenerator[bytes]:
    """The body, refused as soon as it is larger than a form with a file of ``limit``."""
    total = 0
    async with aclosing(request.stream()) as stream:
        async for chunk in stream:
            total += len(chunk)
            if limit is not None and total > limit + _FORM_ROOM:
                raise _too_large(limit)
            yield chunk


async def read_upload_form(
    request: Request, directory: str | None, *, limit: int | None = None
) -> FormData:
    """The request's form, its file written to ``directory`` (None: the temp directory); an
    empty form for a body that is not multipart (every field is then reported missing).
    ``limit``: the largest file, in bytes. The caller closes the form, which removes the file."""
    content_type, _ = parse_options_header(request.headers.get("Content-Type"))
    if content_type != b"multipart/form-data":
        return FormData()
    declared = request.headers.get("content-length", "")
    size = int(declared) if declared.isdigit() else None
    if limit is not None and size is not None and size > limit + _FORM_ROOM:
        raise _too_large(limit)
    if directory is not None and limit is not None:
        free = await asyncio.to_thread(shutil.disk_usage, directory)
        if free.free < (limit if size is None else size) + _KEPT_FREE:
            raise HTTPException(507, detail="Insufficient local upload capacity")
    parser: _UploadVolumeParser | None = None
    try:
        async with aclosing(_up_to(request, limit)) as stream:
            parser = _UploadVolumeParser(
                request.headers, stream, max_files=1, max_fields=8, directory=directory
            )
            form = await parser.parse()
        if limit is not None and any(
            isinstance(part, UploadFile) and (part.size or 0) > limit for part in form.values()
        ):
            raise _too_large(limit)
        return form
    except BaseException as exc:
        # A form not read to its end (a dropped client, a cancelled request, a full
        # volume) leaves no file behind on the volume.
        if parser is not None:
            parser.discard()
        if isinstance(exc, MultiPartException):
            raise HTTPException(400, detail=reply_text(exc.message)) from None
        if isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise HTTPException(507, detail="Insufficient local upload capacity") from None
        raise


class NoFields(BaseModel):
    """A form that holds nothing besides its file."""


def form_schema(required: tuple[str, ...] = ("file",), **fields: dict[str, Any]) -> dict[str, Any]:
    """The ``openapi_extra`` of a route that reads its form itself."""
    properties = {"file": {"type": "string", "format": "binary"}, **fields}
    form = {"type": "object", "required": list(required), "properties": properties}
    return {"requestBody": {"required": True, "content": {"multipart/form-data": {"schema": form}}}}


def uploaded[Fields: BaseModel](
    allowed: Callable[[CurrentUser], Any], fields: type[Fields], limit: int
) -> Callable[..., AsyncGenerator[tuple[UploadFile, Fields]]]:
    """A dependency: the file and the other fields of the request's form, read once
    ``allowed`` has let the signed-in caller pass (it raises if not)."""

    async def received(
        request: Request,
        session: Annotated[AsyncSession, Depends(get_session)],
        caller: Annotated[CurrentUser, Depends(get_current_active_user)],
    ) -> AsyncGenerator[tuple[UploadFile, Fields]]:
        allowed(caller)
        # A slow upload holds no transaction, and no connection of the database.
        await session.commit()
        form = await read_upload_form(request, None, limit=limit)
        try:
            yield file_and_fields(form, fields)
        finally:
            await form.close()

    return received


def json_schema(model: type[BaseModel]) -> dict[str, Any]:
    """The ``openapi_extra`` of a route with :func:`large_json`."""
    content = {"application/json": {"schema": model.model_json_schema()}}
    return {"requestBody": {"required": True, "content": content}}


def large_json[Body: BaseModel](
    allowed: Callable[..., Any], model: type[Body]
) -> Callable[..., Coroutine[Any, Any, Body]]:
    """A dependency: the request's JSON as ``model``, read once the dependency ``allowed`` has
    let the caller pass. Parsed, 7 MB of it can take 150 MB of memory (E1925)."""

    async def received(request: Request, _caller: Any = Depends(allowed)) -> Body:
        kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if kind != "application/json":
            raise HTTPException(415, detail="Send this as application/json")
        try:
            return model.model_validate_json(await request.body())
        except ValidationError as exc:
            errors = exc.errors(include_url=False, include_input=False)
            raise RequestValidationError(
                [{**error, "loc": ("body", *error["loc"])} for error in errors]
            ) from None

    return received


def file_and_fields[Fields: BaseModel](
    form: FormData, model: type[Fields]
) -> tuple[UploadFile, Fields]:
    """The file of ``form`` and its other fields as ``model``, or 422 with all that is wrong."""
    file = form.get("file")
    fields: Fields | None = None
    errors: list[dict[str, Any]] = []
    # A field sent twice took its last value unseen, and a file part sent as text
    # was reported missing: each is refused for what it is.
    for name in sorted({key for key, _ in form.multi_items()}):
        if len(form.getlist(name)) > 1:
            errors.append({"type": "duplicate", "loc": ("body", name), "msg": "Field sent twice"})
    if file is None:
        errors.append({"type": "missing", "loc": ("body", "file"), "msg": "Field required"})
    elif not isinstance(file, UploadFile):
        errors.append(
            {"type": "file_type", "loc": ("body", "file"), "msg": "Expected a file, got text"}
        )
    try:
        fields = model.model_validate({k: v for k, v in form.items() if k != "file"})
    except ValidationError as exc:
        errors += [{**e, "loc": ("body", *e["loc"])} for e in exc.errors(include_url=False)]
    if errors or fields is None or not isinstance(file, UploadFile):
        raise RequestValidationError(errors)
    return file, fields
