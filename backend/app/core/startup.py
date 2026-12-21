# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Startup subsystem health tracking.

This module is intentionally separate from app.main to avoid circular imports
(health.py needs to read subsystem status, but main.py imports the API router).
"""

# Tracks subsystem health after startup. Keys: subsystem name, Values: "healthy" or "degraded"
SUBSYSTEM_STATUS: dict[str, str] = {}

#: Modules that failed at startup, by id: the step that failed ("discover", "load",
#: "routes", "start"). The API serves without them, so readiness is not affected; the
#: health endpoint names them. A broken optional module after an upgrade left its
#: routes missing and every health check green (baseline review B24).
MODULE_FAILURES: dict[str, str] = {}
#: Of those, the ones some active organization has turned on.
MODULE_FAILURES_ENABLED: set[str] = set()
