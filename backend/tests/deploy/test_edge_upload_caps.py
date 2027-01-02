# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The web edge lets a Proxmox ISO through, and only routes that check the caller first.

Release gate 20: the edge capped every request body at 50 MB while the UI accepts a
4 GiB ISO, so every real ISO upload failed at the edge. Only routes that check the caller
before they read the body may pass 50 MB: the ISO upload and the agent release upload
(``tests/api/test_storage_upload_reads_after_auth.py``), the firmware image and the backup a
new installation is restored from (``tests/api/test_large_uploads_read_after_the_check.py``).
"""

from __future__ import annotations

import pathlib
import posixpath
import re
from urllib.parse import unquote

import pytest

from app.core.security_utils import MAX_BACKUP_IMPORT_BYTES, MAX_FIRMWARE_UPLOAD_BYTES


def _frontend() -> pathlib.Path | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / "frontend" / "Caddyfile").is_file():
            return parent / "frontend"
    return None


_FRONTEND = _frontend()
pytestmark = pytest.mark.skipif(
    _FRONTEND is None, reason="frontend/ is not in this checkout (backend-only mount)"
)

ISO = "/api/v1/hypervisor/controllers/0b7e/nodes/pve1/storage/local/upload"
RELEASE = "/api/v1/agents/release-operations/5d0c/upload"
FIRMWARE = "/api/v1/firmware/upload"
VAULT = "/api/v1/setup/restore"
SMALL = ["/api/v1/backups/import", "/api/v1/plugins/install", "/api/v1/hypervisor/vms"]
SMALL += ["/api/v1/setup/admin", "/api/v1/firmware/jobs"]
NGINX = ["nginx.conf", "nginx/http-only.conf", "nginx/ssl.conf"]
_UNITS = {"MB": 10**6, "MiB": 2**20, "GB": 10**9, "GiB": 2**30}


def _bytes(size: str) -> int:
    number, unit = re.fullmatch(r"(\d+)([A-Za-z]+)", size).groups()
    return int(number) * _UNITS[unit]


def _caddy_cap(path: str) -> int:
    """The request_body cap Caddy applies to ``path`` (the one whose matcher matches)."""
    text = (_FRONTEND / "Caddyfile").read_text(encoding="utf-8")
    # The path as it was written and decoded, which is what the API gets. ``path_regexp``
    # shortens it first (E1913).
    path = unquote(path.partition("?")[0])
    of = r"vars_regexp \{http\.request\.orig_uri\.path\} (\S+)"
    single = dict(re.findall(rf"^\t@(\w+) {of}$", text, re.M))
    assert "path_regexp" not in re.sub(r"#.*", "", text)
    negated = {
        name: re.findall(f"not {of}", block)
        for name, block in re.findall(r"^\t@(\w+) \{\n(.*?)^\t\}", text, re.M | re.S)
    }
    caps = []
    for name, size in re.findall(
        r"^\trequest_body @(\w+) \{\n\t\tmax_size (\S+)\n\t\}", text, re.M
    ):
        if name in single:
            hit = re.search(single[name], path) is not None
        else:
            hit = all(re.search(rx, path) is None for rx in negated[name])
        if hit:
            caps.append(_bytes(size))
    assert len(caps) == 1, (path, caps)
    assert "request_body {" not in text  # no cap that applies to every path
    return caps[0]


def test_caddy_lets_a_4_gib_iso_through():
    assert _caddy_cap(ISO) >= 4 * 2**30 + 2**20


def test_caddy_lets_a_signed_agent_release_through():
    assert _caddy_cap(RELEASE) >= 500 * 2**20 + 300 * 1024 + 65536


@pytest.mark.parametrize(
    ("path", "limit"), [(FIRMWARE, MAX_FIRMWARE_UPLOAD_BYTES), (VAULT, MAX_BACKUP_IMPORT_BYTES)]
)
def test_caddy_lets_the_largest_file_of_the_server_through(path, limit):
    """E1910, E1911: a file and its form, and little more than that."""
    assert limit + 2**20 <= _caddy_cap(path) <= limit + 2 * 2**20


@pytest.mark.parametrize("path", SMALL)
def test_caddy_keeps_50_mb_for_every_other_route(path):
    assert _caddy_cap(path) == 50 * 10**6


#: Addresses that a web server shortens to one of an upload, and the API does not.
_STORAGE = ISO.removesuffix("/local/upload")
WRITTEN_OTHERWISE = [
    f"{_STORAGE}/x/content/../upload",
    f"{_STORAGE}/x/content/%2e%2e/upload",
    f"{_STORAGE}/x/content/..%2Fupload",
    f"{_STORAGE}/x/./upload",
    f"{_STORAGE}//x/upload",
    f"{_STORAGE}/a%2F..%2Fx/upload",
    "/api/v1/agents/release-operations/5d0c/content/../upload",
    "/api/v1/firmware/jobs/../upload",
    "/api/v1/setup/admin/%2E%2e/restore",
]


@pytest.mark.parametrize("path", WRITTEN_OTHERWISE)
def test_caddy_compares_the_address_that_the_api_gets(path):
    """E1913: 4 GB for a route that reads its body before it knows who sends it."""
    assert _caddy_cap(path) == 50 * 10**6


@pytest.mark.parametrize("path", [ISO, RELEASE, FIRMWARE, VAULT])
@pytest.mark.parametrize("end", ["", "/", "?a=b", "/?a=b/../c"])
def test_an_upload_is_known_with_a_slash_or_a_query(path, end):
    assert _caddy_cap(path + end) > 200 * 2**20
    for conf in NGINX:
        assert _nginx_takes(conf, path + end), conf


def _nginx_takes(conf: str, written: str) -> bool:
    """Whether a large body for this address is let through: by the location that nginx picks
    for the shortened address, and by the check of the written one in it."""
    text = (_FRONTEND / conf).read_text(encoding="utf-8")
    path = unquote(written.partition("?")[0])
    short = posixpath.normpath(re.sub("//+", "/", path)) + "/" * path.endswith("/")
    for pattern, body in re.findall(r"location ~ (\S+) \{(.*?)\n    \}", text, re.S):
        if re.search(pattern, short):
            check = re.search(
                r'if \(\$request_uri !~ "([^"]+)"\) \{\s*return 400;\s*\}', body
            )
            return check is None or re.search(check.group(1), written) is not None
    return False


@pytest.mark.parametrize("path", WRITTEN_OTHERWISE)
def test_nginx_compares_the_address_that_the_api_gets(path):
    for conf in NGINX:
        assert not _nginx_takes(conf, path), conf


def _nginx_uploads(conf: str) -> dict[str, str]:
    """The body of the one regex location of ``conf`` that ``path`` meets, per upload."""
    text = (_FRONTEND / conf).read_text(encoding="utf-8")
    blocks = re.findall(r"location ~ (\S+) \{(.*?)\n    \}", text, re.S)
    found = {}
    for path in (ISO, RELEASE, FIRMWARE, VAULT):
        hits = [body for pattern, body in blocks if re.search(pattern, path)]
        assert len(hits) == 1, (conf, path, len(hits))
        found[path] = hits[0]
    for path in SMALL:
        assert not any(re.search(pattern, path) for pattern, _ in blocks), (conf, path)
    return found


@pytest.mark.parametrize("conf", NGINX)
def test_nginx_caps_each_upload_as_caddy_does(conf):
    text = (_FRONTEND / conf).read_text(encoding="utf-8")
    assert re.search(r"^\s*client_max_body_size 50m;", text, re.M)
    uploads = _nginx_uploads(conf)
    for path, body in uploads.items():
        cap = re.search(r"client_max_body_size (\d+)m;", body)
        assert cap, (conf, path)
        assert int(cap.group(1)) * 2**20 == _caddy_cap(path), (conf, path)


@pytest.mark.parametrize("conf", NGINX)
def test_nginx_streams_the_uploads_and_waits_for_the_answer(conf):
    for path, body in _nginx_uploads(conf).items():
        assert "proxy_request_buffering off;" in body, (conf, path)
        # The API answers once it has passed the file on: a large ISO takes minutes.
        read = re.search(r"proxy_read_timeout (\d+)s;", body)
        assert read and int(read.group(1)) >= 3600, (conf, path)
