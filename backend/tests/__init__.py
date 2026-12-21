# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN Backend Tests Package
"""

import os

# Durable automation runs hold RUN_DB_RESERVED connections in production; a held
# connection would outlive each test's event loop, so the suite runs without the
# reservation unless a test builds an engine that holds them (build_run_engine). Set
# here, before conftest imports the app.
os.environ.setdefault("RUN_DB_RESERVED", "0")
