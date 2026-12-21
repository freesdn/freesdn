# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""go2rtc holds camera logins; FFmpeg and ffprobe read its login-free RTSP copy.

FFmpeg and ffprobe take an RTSP login only in the URL on their command line, where any
account on the Docker host can read it (``/proc/<pid>/cmdline``) while they run. go2rtc
keeps a stream's source URL in memory (it has no config file: ``docker/Dockerfile.go2rtc``)
and serves the stream without a login on the compose network
(``docker/go2rtc/go2rtc.yaml``: RTSP on :8554 and the API on :1984, internal only).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.core.url_host import url_host

logger = logging.getLogger(__name__)

UNAVAILABLE = "Camera video needs the go2rtc restream service: add `cameras` to COMPOSE_PROFILES"

# Where a recorded window's stream points once go2rtc has connected to the recorder
# (see ``read_once``): nothing listens there, inside go2rtc's own container.
ENDED_SOURCE = "rtsp://127.0.0.1:9/freesdn-source-ended"


#: The only kinds of source FreeSDN gives go2rtc. go2rtc also takes sources that run
#: a program (``exec:``, ``echo:``), evaluate an expression (``expr:``) or hand
#: arguments to FFmpeg (``ffmpeg:``); a camera address stored without the request
#: check (a restored backup, an address a device reported) must never become one
#: (security review 2026-12-12, N1).
SOURCE_SCHEMES = frozenset({"rtsp", "rtsps", "http", "https"})


def check_source(rtsp_url: str) -> None:
    """Refuse a go2rtc source that is not a plain rtsp/rtsps/http/https address.

    The error never carries the address (it can hold a login).
    """
    scheme = rtsp_url.split(":", 1)[0].strip().lower() if ":" in rtsp_url else ""
    if (
        scheme not in SOURCE_SCHEMES
        or not rtsp_url.lower().startswith(scheme + "://")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in rtsp_url)
    ):
        raise ValueError("go2rtc takes only an rtsp, rtsps, http or https address as a source")


def address(name: str) -> str:
    """go2rtc's own RTSP address for stream ``name``: no login in it."""
    host = urlsplit(settings.GO2RTC_URL).hostname or "go2rtc"
    return f"rtsp://{url_host(host)}:{settings.GO2RTC_RTSP_PORT}/{name}"


async def register(name: str, rtsp_url: str, *, timeout: float = 10.0) -> None:
    """Idempotently register/update a camera's RTSP source in go2rtc.

    ``rtsp_url`` carries single-encoded credentials (a valid URL). httpx
    percent-encodes the ``src`` query value; go2rtc decodes it once back to the
    valid URL, so a password like ``P@ssw0rd%^`` round-trips correctly.

    go2rtc keeps the stream in memory only: with no config file to save it to, the
    PUT answers 400 ("could not save") while the stream exists. The stream itself is
    checked instead; anything but a stream that answers raises, and the error never
    carries the URL.
    """
    check_source(rtsp_url)
    base = settings.GO2RTC_URL.rstrip("/")
    # `sidecar`, not `client`: the staging ratchet reads that name as a device client;
    # go2rtc is FreeSDN's own sidecar and these calls change no device.
    async with httpx.AsyncClient(timeout=httpx.Timeout(timeout)) as sidecar:
        put = await sidecar.put(f"{base}/api/streams", params={"name": name, "src": rtsp_url})
        if put.status_code == 200:
            return
        check = await sidecar.get(f"{base}/api/streams", params={"src": name})
        if check.status_code != 200:
            raise RuntimeError(f"go2rtc did not take the stream (HTTP {put.status_code})")


def _connected(stream: Any) -> bool:
    """True once go2rtc has a connection to the source (its producer shows an id).

    Before that, go2rtc reports the producer as ``{"url": ...}``: the source URL with
    its login. Nothing here logs or returns any of it.
    """
    producers = stream.get("producers") if isinstance(stream, dict) else None
    return any(isinstance(p, dict) and p.get("id") for p in producers or [])


async def read_once(name: str, *, poll: float = 0.25, wait: float = 60.0) -> bool:
    """Let stream ``name`` read its source once: when the source ends, it stays ended.

    go2rtc dials a source again whenever it ends, with the URL the stream holds
    (go2rtc 1.9.15 and 1.10.0, ``internal/streams/producer.go``). A finished recorded
    window therefore started over from its beginning (measured on the office NVR, 27.01),
    and a dropped connection would have restarted the window mid-read. Once go2rtc has
    connected, this switches the stream's source to ``ENDED_SOURCE`` with a PATCH, which
    go2rtc applies to the running producer (a PUT would make a new stream): the read in
    progress goes on, a reconnect gets nowhere, and the stream's source no longer
    carries the login. The reader sees its input stop and ends on its own I/O timeout
    (office NVR: FFmpeg exit status 0, the media time never went back).

    Returns True once switched, False if go2rtc did not connect within ``wait`` seconds
    or refused. Never raises (except on cancellation) and never logs a response.
    """
    base = settings.GO2RTC_URL.rstrip("/")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0)) as sidecar:
            while True:
                state = await sidecar.get(f"{base}/api/streams", params={"src": name})
                if state.status_code == 404:
                    return False
                if state.status_code == 200 and _connected(state.json()):
                    switched = await sidecar.patch(
                        f"{base}/api/streams", params={"name": name, "src": ENDED_SOURCE}
                    )
                    if switched.status_code == 200:
                        return True
                    logger.warning(
                        "go2rtc kept the source of stream %s (HTTP %s)", name, switched.status_code
                    )
                    return False
                if loop.time() >= deadline:
                    logger.warning("go2rtc did not connect stream %s in %.0f s", name, wait)
                    return False
                await asyncio.sleep(poll)
    except Exception as exc:
        # the exception type only: an HTTP error can carry a URL
        logger.warning("go2rtc stream %s not held to one read: %s", name, type(exc).__name__)
        return False


async def remove(name: str) -> None:
    """Drop stream ``name`` from go2rtc, and with it the login it held. Never raises.

    Like the PUT, the DELETE answers 400 when go2rtc cannot save its (absent) config
    file, so the stream is checked afterwards; a stream that is still there is logged.
    The DELETE only drops the name: a read still in progress keeps the stream, and its
    source, until the reader leaves (go2rtc 1.9.15 ``internal/streams/api.go``), so
    callers end FFmpeg first.
    """
    base = settings.GO2RTC_URL.rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0)) as sidecar:
            gone = await sidecar.delete(f"{base}/api/streams", params={"src": name})
            if gone.status_code == 200:
                return
            check = await sidecar.get(f"{base}/api/streams", params={"src": name})
            if check.status_code == 200:
                logger.warning("go2rtc kept stream %s (HTTP %s)", name, gone.status_code)
    except Exception as exc:
        # the exception type only: an HTTP error can carry a URL
        logger.warning("go2rtc stream %s not removed: %s", name, type(exc).__name__)
