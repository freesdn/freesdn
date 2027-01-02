# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Startup subsystem health tracking.

This module is intentionally separate from app.main to avoid circular imports
(health.py needs to read subsystem status, but main.py imports the API router).
"""

import logging

from fastapi import FastAPI
from starlette.types import Scope

logger = logging.getLogger(__name__)

# Tracks subsystem health after startup. Keys: subsystem name, Values: "healthy" or "degraded"
SUBSYSTEM_STATUS: dict[str, str] = {}

#: Modules that failed at startup, by id: the step that failed ("discover", "load",
#: "routes", "start"). The API serves without them, so readiness is not affected; the
#: health endpoint names them. A broken optional module after an upgrade left its
#: routes missing and every health check green (baseline review B24).
MODULE_FAILURES: dict[str, str] = {}
#: Of those, the ones some active organization has turned on.
MODULE_FAILURES_ENABLED: set[str] = set()


def build_routes(app: FastAPI) -> None:
    """Build every route now, before the first request.

    FastAPI builds the routes a request passes on the way to its own, so the first request
    for an address that comes late built all 1,300 of them: 1.9 seconds in which the process
    answered nobody (E1898). An address that nobody has passes all of them.

    A route that cannot be built is taken out: every request for one after it, and for an
    address that nobody has, would fail at it.
    """
    nobodys: Scope = {
        "type": "http",
        "method": "GET",
        "path": "/-",
        "root_path": "",
        "headers": [],
    }
    for route in list(app.router.routes):
        try:
            route.matches(nobodys)
        except Exception:
            app.router.routes.remove(route)
            logger.exception("%r could not be built and is not served", route)
