# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The agent release workflow attests every file it publishes (SORT row 86).

Before, a release carried only a SHA256SUMS.txt on the same page as the files it
described: it proved a download was not corrupted, not who built it. The release job
now gives every published file a GitHub build provenance attestation (keyless,
through the job's OIDC identity), and only that job may mint one.
"""

from __future__ import annotations

import pathlib
import re
from typing import Any

import pytest

yaml = pytest.importorskip("yaml")

_ATTEST = "actions/attest-build-provenance@"
_PINNED = re.compile(r"^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$")


def _workflow_path() -> pathlib.Path:
    for parent in pathlib.Path(__file__).resolve().parents:
        candidate = parent / ".github" / "workflows" / "agent-release.yml"
        if candidate.is_file():
            return candidate
    pytest.skip(".github/workflows/agent-release.yml not in this checkout")
    raise AssertionError("unreachable")


def _workflow() -> dict[str, Any]:
    return yaml.safe_load(_workflow_path().read_text(encoding="utf-8")) or {}


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return list(job.get("steps") or [])


def _index(steps: list[dict[str, Any]], name: str) -> int:
    for i, step in enumerate(steps):
        if step.get("name") == name:
            return i
    raise AssertionError(f"no step named {name!r}")


def test_the_release_job_attests_every_published_file() -> None:
    steps = _steps(_workflow()["jobs"]["release"])
    attest = [s for s in steps if str(s.get("uses", "")).startswith(_ATTEST)]
    assert len(attest) == 1, "the release job has no build provenance attestation"
    # Every file the release publishes (``files: release/*``), the checksums too.
    assert attest[0].get("with", {}).get("subject-path") == "release/*"
    published = [s for s in steps if "action-gh-release" in str(s.get("uses", ""))]
    assert len(published) == 1
    assert published[0]["with"]["files"] == "release/*"
    # After the checksums file exists, before the draft release is made.
    at = steps.index(attest[0])
    assert _index(steps, "Generate release checksums") < at < steps.index(published[0])


def test_the_attestation_action_is_pinned_to_a_commit() -> None:
    text = _workflow_path().read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if _ATTEST in line and "uses:" in line]
    assert len(lines) == 1
    ref = lines[0].split("uses:", 1)[1].split("#", 1)[0].strip()
    assert _PINNED.match(ref), ref
    # The version it stands for, as every other action in the file says.
    assert re.search(r"#\s*v\d+\.\d+\.\d+\s*$", lines[0]), lines[0]


def test_only_the_release_job_may_mint_an_attestation() -> None:
    workflow = _workflow()
    assert "id-token" not in (workflow.get("permissions") or {})
    for name, job in workflow["jobs"].items():
        permissions = job.get("permissions") or {}
        if name == "release":
            assert permissions.get("id-token") == "write"
            assert permissions.get("attestations") == "write"
            assert permissions.get("contents") == "write"
            assert set(permissions) == {"contents", "id-token", "attestations"}
        else:
            assert "id-token" not in permissions, name
            assert "attestations" not in permissions, name


def test_every_action_in_the_workflow_is_pinned_to_a_commit() -> None:
    for job_name, job in _workflow()["jobs"].items():
        for step in _steps(job):
            uses = step.get("uses")
            if uses:
                assert _PINNED.match(uses), f"{job_name}: {uses}"


def test_the_release_notes_say_how_to_check_the_attestation() -> None:
    steps = _steps(_workflow()["jobs"]["release"])
    published = next(s for s in steps if "action-gh-release" in str(s.get("uses", "")))
    body = published["with"]["body"]
    assert "sha256sum -c SHA256SUMS.txt" in body
    assert "gh attestation verify" in body


def test_no_job_posts_to_the_retired_release_endpoint() -> None:
    """POST /agents/downloads/releases answers 410 (retired): a job posting to it failed
    at the end of every agent release once FREESDN_SERVER_URL was set."""
    text = _workflow_path().read_text(encoding="utf-8")
    assert "downloads/releases" not in text
    assert "publish-metadata" not in yaml.safe_load(text)["jobs"]


def test_the_release_text_names_the_sbom_as_it_is_published() -> None:
    """1.0.6 published "sbom-1.0.6" and spoke of a file "freesdn-agent-1.0.6.spdx.json": the
    action names the file it uploads after the artifact, not after ``output-file``."""
    jobs = _workflow()["jobs"]
    [sbom] = [s for s in _steps(jobs["sbom"]) if "sbom-action" in str(s.get("uses", ""))]
    [release] = [
        s for s in _steps(jobs["release"]) if "action-gh-release" in str(s.get("uses", ""))
    ]
    name = sbom["with"]["artifact-name"]
    assert name.endswith(".spdx.json")
    assert f"`{name}`" in release["with"]["body"]
