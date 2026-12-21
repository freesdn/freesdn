# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The HA overlay's second API replica is scraped as part of the API job.

A fresh max install with ``--ha`` (2026-12-10) had ha-lb sending half the API
requests to ``api-2``, while Prometheus scraped only ``api:8000``: api-2's request
metrics were missing and the API-down alert (``up{job="freesdn-api"} == 0``) could
not see it. The base config now loads ``scrape.d/*.yml`` and the HA overlay mounts a
job for api-2, relabelled to ``freesdn-api``. Checked with promtool in the shipped
Prometheus image: valid with no file and with the HA file; a second job named
``freesdn-api`` is refused, hence the relabel.
"""

from __future__ import annotations

import pathlib

import pytest

yaml = pytest.importorskip("yaml")


def _repo_root() -> pathlib.Path | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / "docker-compose.ha.yml").is_file() and (parent / "docker").is_dir():
            return parent
    return None


ROOT = _repo_root()
pytestmark = pytest.mark.skipif(ROOT is None, reason="compose files not in this checkout")

HA_FILE = "docker/prometheus/scrape.d/ha-api-2.yml"
MOUNTED_AT = "/etc/prometheus/scrape.d/ha-api-2.yml"


def _load(rel: str) -> dict:
    assert ROOT is not None
    return yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))


def test_the_base_config_loads_overlay_scrape_files() -> None:
    config = _load("docker/prometheus/prometheus.yml")
    assert "/etc/prometheus/scrape.d/*.yml" in config.get("scrape_config_files", [])


def test_the_ha_file_scrapes_api_2_as_the_api_job() -> None:
    base = {j["job_name"]: j for j in _load("docker/prometheus/prometheus.yml")["scrape_configs"]}
    (job,) = _load(HA_FILE)["scrape_configs"]
    assert job["job_name"] not in base, "job names must be unique across scrape files"
    assert job["static_configs"] == [{"targets": ["api-2:8000"]}]
    # Same path and token file as the main API job: production /metrics is fail-closed.
    api = base["freesdn-api"]
    assert job["metrics_path"] == api["metrics_path"]
    assert job["authorization"] == api["authorization"]
    assert {"target_label": "job", "replacement": "freesdn-api"} in job["relabel_configs"]


def test_the_ha_overlay_mounts_it_where_the_base_config_looks() -> None:
    ha = _load("docker-compose.ha.yml")["services"]
    assert "api-2" in ha
    mounts = ha["prometheus"]["volumes"]
    assert f"./{HA_FILE}:{MOUNTED_AT}:ro" in mounts
