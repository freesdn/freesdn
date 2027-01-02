# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The HA load balancer lets through what works without it, and does no change twice.

It refused every body over nginx's 1 MB and gave up after 60 s: with ``--ha``, no Proxmox
ISO and no signed agent release could be uploaded (E1079), and a page read that a plugin's
update had failed which was done (E1021). A PUT or DELETE that took longer was sent to the
second replica too, and slow answers took both replicas out of the pool (E1080). In front of
it stands Caddy, which has limits for bodies and none for time; the nginx edge has both.
"""

from __future__ import annotations

import json
import pathlib
import re
from typing import NamedTuple

import pytest

BALANCER = "docker/ha-lb/nginx.conf"
NGINX_EDGE = "frontend/nginx.conf"
CADDY_EDGE = "frontend/Caddyfile"
SCHEMA = "frontend/openapi.json"


def _repo_root() -> pathlib.Path | None:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / BALANCER).is_file() and (parent / SCHEMA).is_file():
            return parent
    return None


ROOT = _repo_root()
pytestmark = pytest.mark.skipif(ROOT is None, reason="docker/ or frontend/ not in this checkout")

HOUR = 3600
LOCATION = re.compile(
    # With an if in it, or another location, which can have an if as well.
    r"\blocation\s+(?:(=|\^~|~\*?)\s+)?(\S+)\s*\{((?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*)\}",
)


def _read(rel: str) -> str:
    assert ROOT is not None
    text = (ROOT / rel).read_text(encoding="utf-8")
    return re.sub(r"(^|\s)#.*$", "", text, flags=re.M)


class Location(NamedTuple):
    kind: str  # "", "=", "^~", "~" or "~*"
    pattern: str
    body: str  # without the locations in it
    outer: str = ""  # the body of the location it stands in


class Nginx:
    """An nginx configuration with one server, as far as these tests need it."""

    def __init__(self, conf: str) -> None:
        text = _read(conf)
        self.locations: list[Location] = []
        for kind, pattern, body in LOCATION.findall(text):
            own = LOCATION.sub("", body)
            self.locations.append(Location(kind, pattern, own))
            self.locations += [Location(*each, own) for each in LOCATION.findall(body)]
        assert len(self.locations) == len(re.findall(r"\blocation\s", text)), conf
        self.around = LOCATION.sub("", text)

    def location_of(self, path: str) -> Location:
        """The location nginx takes: an exact one, the longest prefix if it is ``^~``, the
        first pattern that matches, the longest prefix."""
        for each in self.locations:
            if each.kind == "=" and each.pattern == path:
                return each
        prefixes = [
            e for e in self.locations if e.kind in ("", "^~") and path.startswith(e.pattern)
        ]
        longest = max(prefixes, key=lambda each: len(each.pattern))
        if longest.kind == "^~":
            return longest
        for each in self.locations:
            ignore_case = re.I if each.kind == "~*" else 0
            if each.kind in ("~", "~*") and re.search(each.pattern, path, ignore_case):
                return each
        return longest

    def location_for(self, method: str, path: str) -> Location:
        """The same, and on to a named one where the method is sent there by a status."""
        found = self.location_of(path)
        by_method = r"if \(\$request_method ~ (\S+)\) \{\s*return (\d+);\s*\}"
        for pattern, status in re.findall(by_method, found.body):
            if re.search(pattern, method.upper()):
                name = re.search(rf"error_page {status} = (@\w+);", found.body)
                assert name is not None, found.pattern
                (found,) = [each for each in self.locations if each.pattern == name[1]]
        return found

    def said(self, location: Location, directive: str) -> str | None:
        """What a directive says there: in the location, or around it."""
        for text in (location.body, location.outer, self.around):
            if found := re.search(rf"^\s*{directive}\s+([^;]+);", text, re.M):
                return found[1]
        return None

    def seconds(self, location: Location, directive: str) -> int:
        """How long nginx waits: 60 s unless it is told otherwise."""
        said = re.fullmatch(r"(\d+)(s|m|h)?", self.said(location, directive) or "60s")
        assert said is not None, directive
        return int(said[1]) * {None: 1, "s": 1, "m": 60, "h": HOUR}[said[2]]

    def streams(self, location: Location) -> bool:
        return self.said(location, "proxy_request_buffering") == "off"


def _api_routes() -> dict[str, set[str]]:
    """The methods of each API route, by its path."""
    paths = json.loads((ROOT / SCHEMA).read_text(encoding="utf-8"))["paths"]
    return {path: set(operations) for path, operations in paths.items()}


def _called(route: str) -> str:
    """A path as it is called: with something in place of each parameter."""
    return re.sub(r"\{\w+\}", "x-1", route)


def test_a_location_inside_another_is_read_with_what_is_around_it() -> None:
    """The nginx edge gives plugin installs more time than the rest of /api."""
    edge = Nginx(NGINX_EDGE)
    install = edge.location_of("/api/v1/plugins/x-1/install")
    assert install.pattern == "/api/v1/plugins/"
    assert edge.seconds(install, "proxy_read_timeout") == 300
    around = edge.location_of("/api/v1/devices/")
    assert around.pattern == "/api"
    assert edge.said(install, "proxy_send_timeout") == edge.said(around, "proxy_send_timeout")
    assert edge.said(around, "proxy_read_timeout") != "300s"


# ── E1079 ────────────────────────────────────────────────────────────────────


def test_the_balancer_has_no_body_limit_of_its_own() -> None:
    assert re.findall(r"client_max_body_size\s+(\S+);", _read(BALANCER)) == ["0"]
    assert "client_max_body_size 0;" in Nginx(BALANCER).around


@pytest.mark.parametrize("edge", [NGINX_EDGE, CADDY_EDGE])
def test_what_an_edge_lets_through_as_an_exception_is_streamed(edge) -> None:
    """A route with a limit of its own at an edge is one for large files. It needs a block
    here as well, or the whole file is written to this container's disk first."""
    if edge == NGINX_EDGE:
        own = [e.pattern for e in Nginx(edge).locations if "client_max_body_size" in e.body]
    else:
        text = _read(edge)
        compared = r"vars_regexp \{http\.request\.orig_uri\.path\} (\S+)"
        matchers = dict(re.findall(rf"^\t@(\w+) {compared}$", text, re.M))
        limited = re.findall(r"^\trequest_body @(\w+)", text, re.M)
        own = [matchers[name] for name in limited if name in matchers]
        # The one other limit is for whatever these patterns do not match.
        assert len(limited) == len(own) + 1
        assert re.findall(f"not {compared}", text) == own
    assert own
    routes, balancer = _api_routes(), Nginx(BALANCER)
    for pattern in own:
        matched = [route for route in routes if re.search(pattern, _called(route))]
        assert matched, f"{pattern}: no such API route"
        for route in matched:
            for method in routes[route]:
                assert balancer.streams(balancer.location_for(method, _called(route))), route


# ── E1080 ────────────────────────────────────────────────────────────────────


def test_no_call_is_cut_that_works_without_the_balancer() -> None:
    """Caddy waits without a limit. An hour is what the longest upload needs."""
    balancer = Nginx(BALANCER)
    shorter = []
    for route, methods in _api_routes().items():
        for method in methods:
            here = balancer.location_for(method, _called(route))
            for directive in (
                "proxy_read_timeout",
                "proxy_send_timeout",
                "client_body_timeout",
                "send_timeout",
            ):
                if balancer.seconds(here, directive) < HOUR:
                    shorter.append((method, route, directive))
    assert shorter == []


def test_the_balancer_waits_as_long_as_the_nginx_edge() -> None:
    edge, balancer = Nginx(NGINX_EDGE), Nginx(BALANCER)
    shorter = []
    for route, methods in _api_routes().items():
        there = edge.location_of(_called(route))
        for method in methods:
            here = balancer.location_for(method, _called(route))
            for directive in ("proxy_read_timeout", "proxy_send_timeout"):
                if balancer.seconds(here, directive) < edge.seconds(there, directive):
                    shorter.append((method, route, directive))
            if edge.streams(there) and not balancer.streams(here):
                shorter.append((method, route, "proxy_request_buffering"))
    assert shorter == []


def test_no_change_is_sent_to_both_replicas() -> None:
    """nginx sends a request to the other replica when the first one fails: a read, and a
    POST or PATCH that was not sent yet, but a PUT or DELETE always. E1080: a slow write to a
    device was done by both."""
    balancer = Nginx(BALANCER)
    wrong = []
    for route, methods in _api_routes().items():
        for method in methods:
            here = balancer.location_for(method, _called(route))
            # nginx's own when nothing is said.
            again = (balancer.said(here, "proxy_next_upstream") or "error timeout").split()
            if method in ("put", "delete"):
                right = again == ["off"]
            else:  # a lost replica is skipped, as far as nginx does that without harm
                assert method in ("get", "head", "options", "post", "patch"), method
                right = again == ["error", "timeout"]
            if not right:
                wrong.append((method, route, again))
    assert wrong == []


def test_a_slow_answer_does_not_take_a_replica_out_and_a_lost_one_does() -> None:
    """nginx counts an answer that is not there in time as a failed attempt, like a lost
    connection. E1080: after three slow calls each, no replica was left for ten seconds."""
    balancer = Nginx(BALANCER)
    servers = re.findall(r"^\s*server\s+(\S+:\d+)\s+(.*);", _read(BALANCER), re.M)
    assert [name for name, _ in servers] == ["api:8000", "api-2:8000"]
    for _, counted in servers:
        assert re.fullmatch(r"max_fails=[1-9] fail_timeout=10s", counted.strip()), counted
    proxied = [each for each in balancer.locations if "proxy_pass" in each.body]
    assert len(proxied) > 1
    for each in proxied:
        assert "proxy_pass http://api_pool;" in each.body, each.pattern
        assert balancer.seconds(each, "proxy_read_timeout") >= HOUR, each.pattern
        # One that cannot be reached is noticed at once.
        assert balancer.seconds(each, "proxy_connect_timeout") <= 5, each.pattern


# ── E1093 ────────────────────────────────────────────────────────────────────


def test_a_few_hundred_open_pages_find_a_connection() -> None:
    """Each holds two, its WebSocket from the edge and to the API: with 256 in all, no more
    than 128 pages got one. Each is an open file too, and a container may start with 1024."""
    text = _read(BALANCER)
    assert re.findall(r"worker_processes\s+(\w+);", text) == ["1"]
    [connections] = re.findall(r"worker_connections\s+(\d+);", text)
    [files] = re.findall(r"worker_rlimit_nofile\s+(\d+);", text)
    assert int(connections) >= 4096
    assert int(files) > int(connections)
