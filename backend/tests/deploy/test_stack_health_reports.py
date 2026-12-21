# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The installer and the HA standby report what is healthy, each part apart (B25).

The installer's last probe was the edge's /healthz, a fixed reply from Caddy itself:
with the API behind it gone it still passed, and the installer said the stack was
healthy. The HA standby's health check was pg_isready, which answers for a standby
that has lost its primary, or that never followed one. These run the two shipped
scripts with a fake ``curl`` and a fake ``psql`` on PATH, and check their wiring.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
WAIT = ROOT / "scripts" / "wait-for-stack.sh"
HEALTH = ROOT / "docker" / "postgres" / "standby-health.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

EDGE = "https://freesdn.test:8443/healthz"
READY = "https://freesdn.test:8443/api/v1/health/ready"

_FAKE_CURL = """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$CURL_LOG"
url="${@: -1}"
case "$url" in
  */healthz) code=${EDGE_CODE:-200} ;;
  */health/ready) code=${READY_CODE:-200} ;;
  *) code=000 ;;
esac
printf '%s' "$code"
[ "$code" = 000 ] && exit 7
exit 0
"""

_FAKE_PSQL = """#!/usr/bin/env bash
if [ "${FAKE_RC:-0}" != 0 ]; then
  echo "psql: error: connection to server failed" >&2
  exit "$FAKE_RC"
fi
printf '%s\\n' "$FAKE_ROW"
"""


def _bin(tmp_path: Path, name: str, body: str) -> Path:
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    tool = folder / name
    tool.write_text(body, encoding="utf-8", newline="\n")
    tool.chmod(0o755)
    return folder


def _wait(tmp_path: Path, *extra: str, **codes: str) -> subprocess.CompletedProcess[str]:
    folder = _bin(tmp_path, "curl", _FAKE_CURL)
    env = {
        **os.environ,
        "PATH": f"{folder}{os.pathsep}{os.environ['PATH']}",
        "CURL_LOG": str(tmp_path / "curl.log"),
        "WAIT_SECONDS": "1",
        "WAIT_INTERVAL": "0.1",
        **codes,
    }
    return subprocess.run(
        ["bash", str(WAIT), EDGE, READY, *extra],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )


def test_the_stack_is_ready_when_the_edge_and_the_api_behind_it_answer(tmp_path: Path) -> None:
    result = _wait(tmp_path)
    assert result.returncode == 0, result.stderr
    assert f"edge: answers at {EDGE}" in result.stdout
    assert f"api: ready through the edge at {READY}" in result.stdout


def test_an_edge_with_no_api_behind_it_is_not_ready(tmp_path: Path) -> None:
    """The finding: Caddy answers /healthz itself; the API behind it was gone."""
    result = _wait(tmp_path, READY_CODE="502")
    assert result.returncode == 4
    assert "the edge answers" in result.stderr
    assert "the API behind it is not ready" in result.stderr
    assert "last status 502" in result.stderr


def test_an_edge_that_does_not_answer_is_named(tmp_path: Path) -> None:
    result = _wait(tmp_path, EDGE_CODE="000")
    assert result.returncode == 4
    assert f"the edge did not answer at {EDGE}" in result.stderr


def test_a_redirect_is_not_an_answer(tmp_path: Path) -> None:
    """curl -sf passes a 308, and Caddy 308s plain HTTP to HTTPS on a hostname site."""
    result = _wait(tmp_path, READY_CODE="308")
    assert result.returncode == 4
    assert "last status 308" in result.stderr


def test_the_curl_options_reach_both_probes(tmp_path: Path) -> None:
    resolve = "freesdn.test:8443:127.0.0.1"
    result = _wait(tmp_path, "--resolve", resolve)
    assert result.returncode == 0, result.stderr
    probes = (tmp_path / "curl.log").read_text(encoding="utf-8").splitlines()
    assert [line.endswith(EDGE) for line in probes] == [True, False]
    assert all(f"--resolve {resolve}" in line for line in probes)


def test_install_sh_waits_for_the_api_through_the_edge() -> None:
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert 'scripts/wait-for-stack.sh" "$URL_HEALTH" "$URL_READY"' in install
    # One readiness URL per kind of install: dev, plain HTTP, HTTPS site.
    assert install.count('URL_READY="') == 3
    assert install.count('/api/v1/health/ready"') == 3
    assert 'ok "Healthy at $URL_HEALTH"' not in install
    # With --ha, replication is reported on its own line.
    assert "exec -T postgres-standby" in install
    assert "bash /standby-health.sh" in install


def _health(tmp_path: Path, row: str, *, rc: int = 0, **env: str) -> tuple[int, str]:
    folder = _bin(tmp_path, "psql", _FAKE_PSQL)
    result = subprocess.run(
        ["bash", str(HEALTH)],
        capture_output=True,
        text=True,
        timeout=30,
        env={
            **os.environ,
            "PATH": f"{folder}{os.pathsep}{os.environ['PATH']}",
            "FAKE_ROW": row,
            "FAKE_RC": str(rc),
            **env,
        },
    )
    return result.returncode, result.stdout.strip()


def test_a_streaming_standby_is_healthy_and_says_so(tmp_path: Path) -> None:
    code, line = _health(tmp_path, "t|streaming|4|1024")
    assert code == 0
    assert line == "role standby; receiver streaming; last message 4s ago; replay lag 1024 bytes"


@pytest.mark.parametrize("receiver", ["none", "starting", "waiting", "stopping"])
def test_a_standby_that_answers_but_does_not_stream_is_unhealthy(
    tmp_path: Path, receiver: str
) -> None:
    """The finding: replication stopped, PostgreSQL kept answering, pg_isready passed."""
    code, line = _health(tmp_path, f"t|{receiver}|0|0")
    assert code == 1
    assert "not streaming from the primary" in line


def test_a_silent_primary_past_the_limit_is_unhealthy(tmp_path: Path) -> None:
    assert _health(tmp_path, "t|streaming|90|0")[0] == 0
    code, line = _health(tmp_path, "t|streaming|91|0")
    assert code == 1 and "nothing from the primary for 91s" in line
    assert _health(tmp_path, "t|streaming|91|0", STANDBY_MAX_SILENCE_SECONDS="120")[0] == 0


def test_replay_lag_past_the_limit_is_unhealthy(tmp_path: Path) -> None:
    code, line = _health(tmp_path, "t|streaming|1|268435457")
    assert code == 1 and "replay 268435457 bytes behind" in line
    assert _health(tmp_path, "t|streaming|1|268435456")[0] == 0


def test_a_server_not_in_recovery_is_healthy_only_when_promoted_on_purpose(
    tmp_path: Path,
) -> None:
    code, line = _health(tmp_path, "f|none|0|0")
    assert code == 1 and "not in recovery" in line
    assert "POSTGRES_STANDBY_PROMOTED=true" in line
    promoted = _health(tmp_path, "f|none|0|0", STANDBY_PROMOTED="true")
    assert promoted == (0, "role primary (promoted on purpose)")


def test_a_standby_that_does_not_answer_is_unhealthy(tmp_path: Path) -> None:
    code, line = _health(tmp_path, "", rc=2)
    assert code == 1 and line.startswith("standby: PostgreSQL does not answer")


def test_the_ha_standby_is_checked_by_the_script_not_pg_isready() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.ha.yml").read_text(encoding="utf-8"))
    standby = compose["services"]["postgres-standby"]
    assert standby["healthcheck"]["test"] == ["CMD", "bash", "/standby-health.sh"]
    assert "./docker/postgres/standby-health.sh:/standby-health.sh:ro" in standby["volumes"]
    env = standby["environment"]
    assert env["STANDBY_PROMOTED"] == "${POSTGRES_STANDBY_PROMOTED:-false}"
    assert env["STANDBY_MAX_SILENCE_SECONDS"] == "${POSTGRES_STANDBY_MAX_SILENCE_SECONDS:-90}"
