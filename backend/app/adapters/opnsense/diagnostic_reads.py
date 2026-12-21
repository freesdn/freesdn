# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense 26.x diagnostics answers, shaped for the gateway page.

Checked on the lab OPNsense 26.7 (2026-12-07, R29 of the live plan):

* The state table is ``POST diagnostics/firewall/query_states`` (a paged search:
  ``rows``, ``total``). ``GET diagnostics/firewall/pf_states``, which FreeSDN read,
  answers only the table's size (``{"current", "limit"}``), so the page listed no
  connection. A row's ``bytes`` and ``pkts`` are two counters, one per direction.
* A DNS lookup of an address is ``GET diagnostics/dns/reverse_lookup?address=``
  (``{address: name}``; the address itself when it has no name). Given as a path
  segment, as FreeSDN sent it, the answer is an empty body. A name is looked up
  through ``POST diagnostics/dns_diagnostics/set`` (an in-memory model: it runs
  ``drill`` for A, AAAA, MX and TXT and writes no configuration), which answers
  ``{"result": "ok", "response": {type: {"answers": [lines], "query_time",
  "server"}}}`` or ``{"response": {"error_message": ...}}``.
"""

from __future__ import annotations

from typing import Any

#: Rows of the state table read at most (pfSense reads the same number).
STATE_ROWS = 1000


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _endpoint(address: Any, port: Any) -> str:
    addr, number = _text(address), _text(port)
    if not addr:
        return ""
    if not number:
        return addr
    return f"[{addr}]:{number}" if ":" in addr else f"{addr}:{number}"


def _total(value: Any) -> int | None:
    """One counter, or the sum of a ``[one way, other way]`` pair."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if (
        isinstance(value, (list, tuple))
        and value
        and all(isinstance(v, int) and not isinstance(v, bool) for v in value)
    ):
        return sum(value)
    return None


def connections(raw: Any, limit: int = STATE_ROWS) -> dict[str, Any]:
    """``query_states`` as the diagnostics page's connection rows.

    ``count`` is every state on the box (its ``total``); ``truncated`` when the read
    stopped at ``limit`` with more on the box.
    """
    rows = raw.get("rows") if isinstance(raw, dict) else None
    out = [
        {
            "protocol": _text(row.get("proto")),
            "source": _endpoint(row.get("src_addr"), row.get("src_port")),
            "destination": _endpoint(row.get("dst_addr"), row.get("dst_port")),
            "nat": _endpoint(row.get("nat_addr"), row.get("nat_port")),
            "state": _text(row.get("state")),
            "direction": _text(row.get("direction")),
            "interface": _text(row.get("interface")),
            "rule": _text(row.get("descr")),
            "bytes": _total(row.get("bytes")),
            "packets": _total(row.get("pkts")),
            "age": _text(row.get("age")),
            "expires_in": _text(row.get("expires")),
        }
        for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, dict)
    ]
    total = raw.get("total") if isinstance(raw, dict) else None
    count = total if type(total) is int and total >= len(out) else len(out)
    return {"connections": out, "count": count, "truncated": count > len(out)}


def dns_answer(hostname: str, raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    """A lookup's answer as ``({"hostname", "results": [rows], ...}, None)``, or
    ``(None, reason)`` when the firewall says the lookup failed.

    A forward lookup's rows are its answer lines (``name``, ``ttl``, ``type``,
    ``value``); a reverse lookup's is the address's name (none when it has none).
    """
    if not isinstance(raw, dict):
        return None, "OPNsense gave no answer to the lookup"
    if "response" in raw or "result" in raw:
        if raw.get("result") == "failed":
            fields = raw.get("validations")
            reason = "; ".join(str(v) for v in fields.values()) if isinstance(fields, dict) else ""
            return None, reason or "OPNsense refused the lookup"
        response = raw.get("response")
        if not isinstance(response, dict):
            return None, "OPNsense gave no answer to the lookup"
        if response.get("error_message"):
            return None, str(response["error_message"])
        results: list[dict[str, Any]] = []
        server = query_time = None
        for qtype, section in response.items():
            if not isinstance(section, dict):
                continue
            server = server or section.get("server")
            query_time = query_time or section.get("query_time")
            for line in section.get("answers") or []:
                parts = str(line).split()
                if len(parts) >= 5 and parts[2] == "IN":
                    results.append(
                        {
                            "type": parts[3],
                            "name": parts[0],
                            "ttl": parts[1],
                            "value": " ".join(parts[4:]),
                        }
                    )
                else:
                    results.append({"type": str(qtype), "name": "", "ttl": "", "value": str(line)})
        return {
            "hostname": hostname,
            "results": results,
            "server": _text(server),
            "query_time": _text(query_time),
        }, None
    name = raw.get(hostname)
    found = isinstance(name, str) and name and name != hostname
    return {
        "hostname": hostname,
        "results": ([{"type": "PTR", "name": hostname, "ttl": "", "value": name}] if found else []),
    }, None
