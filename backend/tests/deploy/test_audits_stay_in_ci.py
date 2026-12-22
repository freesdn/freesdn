# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Dependency audits run in our CI, never in an operator's install (SORT E103).

``install.sh`` builds the images, so a step whose verdict comes from an advisory
database can fail an unchanged release on the day an advisory appears. ``pnpm audit``
in docker/Dockerfile.prometheus did that to every pro and max install of
27.01.0-beta.1. The audit now runs in the blocking ``dependency-audit`` job.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.deploy.test_build_tools_pinned import DOCKERFILES, _instructions

yaml = pytest.importorskip("yaml")

APP = Path(__file__).resolve().parents[3]
WORKFLOW = APP / ".github" / "workflows" / "ci.yml"
AUDIT_SCRIPT = APP / "scripts" / "audit_prometheus_ui.sh"
INSTALL_SCRIPTS = [
    path
    for name in ("install.sh", "scripts/start.sh", "scripts/start.ps1", "scripts/selfheal.py")
    if (path := APP / name).is_file()
]
AUDIT = re.compile(
    r"\b(?:npm|pnpm|yarn|bun|cargo|bundle)\s+(?:run\s+)?audit\b"
    r"|\bpip[-_]audit\b|\bgovulncheck\b|\bosv-scanner\b"
    r"|\b(?:trivy|grype)\s+\S|\baudit_prometheus_ui\b",
    re.I,
)


def _audits(text: str) -> list[str]:
    return [" ".join(i.split()) for i in _instructions(text) if AUDIT.search(i)]


def test_the_check_finds_an_audit() -> None:
    text = (
        "FROM x\n# pnpm audit in a comment is fine\n"
        "RUN pnpm install --frozen-lockfile \\\n    && pnpm audit --audit-level=high\n"
        "RUN npm ci && npm run build\n"
        "RUN python -m pip_audit\n"
    )
    assert _audits(text) == [
        "RUN pnpm install --frozen-lockfile && pnpm audit --audit-level=high",
        "RUN python -m pip_audit",
    ]


@pytest.mark.skipif(not DOCKERFILES, reason="Dockerfiles not present")
def test_no_install_step_runs_an_audit() -> None:
    found = {
        str(path.relative_to(APP)): hits
        for path in [*DOCKERFILES, *INSTALL_SCRIPTS]
        if (hits := _audits(path.read_text(encoding="utf-8")))
    }
    assert found == {}, f"audits belong in CI's dependency-audit job: {found}"


@pytest.mark.skipif(not WORKFLOW.is_file(), reason="workflow not present")
def test_the_blocking_ci_job_audits_the_prometheus_ui() -> None:
    assert AUDIT_SCRIPT.is_file()
    assert "audit --audit-level=high" in AUDIT_SCRIPT.read_text(encoding="utf-8")
    job = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["dependency-audit"]
    assert not job.get("continue-on-error")
    steps = [s for s in job["steps"] if "scripts/audit_prometheus_ui.sh" in s.get("run", "")]
    assert len(steps) == 1
    assert not steps[0].get("continue-on-error") and "if" not in steps[0]
