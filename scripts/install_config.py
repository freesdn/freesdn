#!/usr/bin/env python3
"""Create or update installer configuration without exposing or rotating secrets.

Run from the installation directory. Only regular, singly linked files owned by
the invoking account may be updated. Existing credentials are preserved; all
writes use mode 0600, including under a permissive caller umask.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import string
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote


def validate_origin(domain: str, email: str) -> None:
    if domain and (
        len(domain) > 253
        or any(
            not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in domain.split(".")
        )
    ):
        raise ValueError(
            "--domain requires a DNS hostname without a scheme, port or path"
        )
    if email and (
        not domain
        or len(email) > 254
        or not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", email)
    ):
        raise ValueError("--email requires --domain and a single valid email address")


def read_existing(path: Path) -> tuple[str, os.stat_result] | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
        ):
            raise ValueError(
                "Configuration must be a regular, singly linked file owned by this account"
            )
        return stream.read(), info


def write_private(path: Path, content: str, previous: os.stat_result | None) -> None:
    def enforce_private(fd: int) -> None:
        os.fchmod(fd, 0o600)
        if os.fstat(fd).st_mode & 0o777 != 0o600:
            raise ValueError(
                "Filesystem cannot enforce private configuration permissions; use a Linux filesystem"
            )

    if previous is None:
        # O_EXCL also refuses dangling symlinks and a concurrent installation.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            try:
                enforce_private(stream.fileno())
            except (OSError, ValueError):
                if path.lstat().st_ino == os.fstat(stream.fileno()).st_ino:
                    path.unlink()
                raise
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    else:
        fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                enforce_private(stream.fileno())
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            current = path.lstat()
            if (
                current.st_dev,
                current.st_ino,
                current.st_mtime_ns,
                current.st_size,
            ) != (
                previous.st_dev,
                previous.st_ino,
                previous.st_mtime_ns,
                previous.st_size,
            ) or current.st_nlink != 1:
                raise ValueError(
                    "Configuration changed during installation; retry after other writers stop"
                )
            os.replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def env_value(content: str, key: str, environ: Mapping[str, str] | None = None) -> str | None:
    """What Docker Compose uses for ``key`` with this environment file: the shell's
    value first, else the file's last assignment read as Compose reads it
    (``dotenv_assignments`` and ``effective_value``: a quoted value across lines, an
    inline comment, ``KEY: value``, references). None when neither names it;
    UnresolvedSetting, naming the key, for a form the installer does not read as
    Compose does. Each line was read on its own before, so a line inside a multiline
    quoted value was taken for an assignment, and a value kept its quotes and comment.
"""
    shell = os.environ if environ is None else environ
    return effective_value(key, dotenv_assignments(content), shell)


def ensure_backup_key_placeholder(root: Path, env_path: Path) -> str:
    """Pre-create the pg-backup public-key file so Docker never makes it a directory.

    The tier env files point BACKUP_GPG_PUBLIC_KEY_PATH at a file no install
    ships. Compose short-syntax binds create a MISSING source as a root-owned
    directory, after which the documented ``gpg --export > <path>`` fails and
    even removing it needs root. An empty regular file instead is mounted as a
    file; pg-backup treats it as "no key yet", and writing the key into it later
    (same inode) is seen by the running container.

    Returns ``present``, ``missing`` (placeholder created or already empty),
    ``directory``, ``unmanaged`` (absolute/outside path left to the operator) or
    ``unset``.
    """
    try:
        value = env_value(env_path.read_text(encoding="utf-8"), "BACKUP_GPG_PUBLIC_KEY_PATH")
    except UnresolvedSetting:
        return "unmanaged"
    if not value:
        return "unset"
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        return "unmanaged"
    target = root / relative
    parent = target.parent
    try:
        parent_info = os.lstat(parent)
    except FileNotFoundError:
        return "unmanaged"
    if not stat.S_ISDIR(parent_info.st_mode):
        return "unmanaged"
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        try:
            os.fchmod(fd, 0o644)
        finally:
            os.close(fd)
        return "missing"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if not stat.S_ISREG(info.st_mode):
        return "unmanaged"
    return "present" if info.st_size > 0 else "missing"


# Generated values an EXISTING environment file gains when it lacks them.
#
# Deliberately an allow-list, not "every __CHANGE_ME__ key in the example":
# backfilling ENCRYPTION_SALT or SECRET_KEY into a file that predates them would
# silently re-key every stored credential. METRICS_AUTH_TOKEN is safe to add:
# it only authorises Prometheus to read /metrics, and an install created before
# the tier examples carried it has a Prometheus whose own API target is DOWN.
BACKFILLED_SECRETS = ("METRICS_AUTH_TOKEN",)


def _closing_quote(text: str, quote: str, start: int) -> int:
    """Where the quoted value ``quote`` opened closes in ``text``, searching from
    ``start``; -1 when it does not. In either quote a backslash escapes the next
    character: ``\\"`` and ``\\'`` do not close, a quote after ``\\\\`` does. Docker
    Compose v5.8.1 reads ``A='a\\'b'`` as ``a'b`` and ``B='x\\\\'`` as ``x\\\\``; a
    single-quoted value was read as closing at an escaped quote.
    """
    at = start
    while at < len(text):
        if text[at] == "\\":
            at += 2
            continue
        if text[at] == quote:
            return at
        at += 1
    return -1


def dotenv_value(raw: str) -> str:
    """A value as Docker Compose reads it from an environment file: a quoted one up to
    its closing quote (across lines), an unquoted one up to an inline comment (a ``#``
    after whitespace). ``DB_HOST=pgbouncer # bundled pooler`` is ``pgbouncer``."""
    text = raw.strip()
    if text[:1] in ("'", '"'):
        end = _closing_quote(text, text[0], 1)
        value = text[1:end] if end > 0 else text[1:]
        # In single quotes Compose reads ``\'`` as the quote and keeps every other
        # backslash as written (``'a\nb'`` is ``a\nb``).
        return value.replace("\\'", "'") if text[0] == "'" else value
    return re.split(r"\s#", text, maxsplit=1)[0].rstrip()


def dotenv_assignment(line: str) -> tuple[str, str] | None:
    """A line of an environment file as Docker Compose reads it: the key up to the
    first ``=`` or ``:`` (an ``export`` before it dropped) and the raw value after it;
    None for a line that assigns nothing (blank, a comment, a key alone, which takes
    the shell's value: the installer reads the shell first already). ``DB_HOST:
    pgbouncer`` is DB_HOST (only ``=`` was read, and a pooled
    install read as direct); in ``DB_HOST:=x`` the value is ``=x`` and in
    ``DB_HOST=pg: x`` it is ``pg: x``, as Docker Compose v5.8.1 reads them."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    at = min((i for i in (text.find("="), text.find(":")) if i >= 0), default=-1)
    if at < 0:
        return None
    key = re.sub(r"^export\s+", "", text[:at].strip()).strip()
    return (key, text[at + 1 :].strip()) if key else None


def dotenv_entries(content: str) -> list[tuple[list[str], tuple[str, str] | None]]:
    """The lines of an environment file as Docker Compose reads them, each entry its
    lines and what they assign (``dotenv_assignment``; None for lines that assign
    nothing). A quoted value runs to its closing quote, across lines: a line inside it
    assigns nothing of its own (``NOTES='a`` then ``DB_HOST: postgres`` then ``'`` is
    NOTES alone, as Docker Compose v5.8.1 reads it: the line
    inside was read as DB_HOST). UnresolvedSetting, naming the key, for a quoted value
    that never closes (Compose refuses the file)."""
    entries: list[tuple[list[str], tuple[str, str] | None]] = []
    lines = content.splitlines()
    at = 0
    while at < len(lines):
        line = lines[at]
        at += 1
        assigned = dotenv_assignment(line)
        if assigned is None:
            entries.append(([line], None))
            continue
        key, value = assigned
        quote = value[:1]
        if quote not in ("'", '"') or _closing_quote(value, quote, 1) >= 0:
            entries.append(([line], assigned))
            continue
        taken = [line]
        parts = [value]
        while True:
            if at >= len(lines):
                raise UnresolvedSetting(key)
            more = lines[at]
            at += 1
            taken.append(more)
            parts.append(more)
            if _closing_quote(more, quote, 0) >= 0:
                break
        entries.append((taken, (key, "\n".join(parts))))
    return entries


def dotenv_assignments(content: str) -> list[tuple[str, str]]:
    """What an environment file assigns, in order (``dotenv_entries``)."""
    return [assigned for _, assigned in dotenv_entries(content) if assigned is not None]


class UnresolvedSetting(ValueError):
    """A setting the installer decides from, written in a form it cannot resolve."""


#: ``$$``, ``${...}`` and ``$NAME`` in a value, as Compose interpolates them.
_REFERENCE = re.compile(r"\$(?:(\$)|\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
#: What the installer resolves inside ``${...}``: a name, with ``:-`` or ``-`` and a
#: default without references, or ``:?`` or ``?`` and a message (the name's value when
#: it is set, as Compose takes it; unresolved when Compose refuses the file for it, a
#: refusal ``refused_settings`` reports). ``:+``, ``+`` and nesting are refused. A
#: message is never part of the value, so it may hold a ``$`` (``${B?set $B}``), except
#: one opening a nested ``${`` (12-18 recheck: such a message left the name unresolved).
_BRACED = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)(?:(:?-)([^$]*)|(:?\?)((?:[^$]|\$(?!\{))*))?", re.DOTALL
)

if TYPE_CHECKING:
    #: An environment file's assignments in their order, or (in tests) a mapping of
    #: them. Only for annotations: the host's python3 may predate ``X | Y`` at runtime.
    Assignments = Mapping[str, str] | Sequence[tuple[str, str]]


def file_values(assignments: Assignments, environ: Mapping[str, str]) -> dict[str, str | None]:
    """Every key of an environment file as Compose reads it: the assignments in order,
    each value read as Compose reads it (``dotenv_value``; a single-quoted one
    literally) with ``$NAME``, ``${NAME}``, ``${NAME:-default}`` and ``${NAME-default}``
    resolved from the shell first, then from the assignments BEFORE it (a later
    assignment wins for its key but is not seen by an earlier reference). None for a
    value in a form the installer does not resolve, or one that refers to such a value.
    Before, a reference was resolved from the whole file, later lines too.
    """
    pairs = list(assignments.items()) if isinstance(assignments, Mapping) else assignments
    out: dict[str, str | None] = {}
    for key, raw in pairs:
        out[key] = _interpolated(raw.strip(), out, environ)
    return out


def _interpolated(raw: str, earlier: Mapping[str, str | None], environ: Mapping[str, str]) -> str | None:
    text = dotenv_value(raw)
    if raw[:1] == "'":
        return text
    if raw[:1] == '"' and "\\" in text:
        # Compose reads escapes in a double-quoted value (``\\"``, ``\\n``): not
        # resolved here.
        return None
    unresolved = False

    def resolve(match: re.Match[str]) -> str:
        nonlocal unresolved
        if match.group(1):
            return "$"
        name, form, default = match.group(3), None, ""
        if name is None:
            braced = _BRACED.fullmatch(match.group(2))
            if braced is None:
                unresolved = True
                return ""
            name, dash, given, ask, _message = braced.groups()
            form, default = dash or ask, given or ""
        found: str | None = None
        if name in environ:
            found = environ[name]
        elif name in earlier:
            found = earlier[name]
            if found is None:
                unresolved = True
                return ""
        if form in ("?", ":?"):
            # A later ``${A:?...}`` reads what this one resolves to: left unresolved,
            # its check was skipped, and Compose refused a file the installer went on
            # with (12-18 review, Medium).
            if found is None or (form == ":?" and found == ""):
                unresolved = True
                return ""
            return found
        if form == ":-" and not found:
            return default
        if form == "-" and found is None:
            return default
        return found or ""

    value = _REFERENCE.sub(resolve, text)
    return None if unresolved else value


#: ``${NAME:?message}`` and ``${NAME?message}``: Docker Compose refuses the file when
#: NAME is unset (with ``:?``, also when it is empty).
_REQUIRED = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?)\?[^}]*\}")


def refused_settings(
    assignments: Assignments, environ: Mapping[str, str] | None = None
) -> list[str]:
    """The keys of an environment file whose value makes Docker Compose refuse the
    file: a ``${NAME:?...}`` or ``${NAME?...}`` naming what neither the shell nor an
    earlier assignment sets (with ``:?``, also one set empty). The reader resolved only
    the key it was asked for, so an installer run went on, making keys, for a file
    Compose then refused (12-17 evening logic review, Medium). A name an earlier value
    sets in a form the installer does not resolve is left to Compose."""
    shell = os.environ if environ is None else environ
    pairs = list(assignments.items()) if isinstance(assignments, Mapping) else assignments
    earlier: dict[str, str | None] = {}
    refused: list[str] = []
    for key, raw in pairs:
        text = raw.strip()
        if text[:1] != "'":  # a single-quoted value is taken as written
            for name, colon in _REQUIRED.findall(dotenv_value(text).replace("$$", "")):
                if name in shell:
                    value: str | None = shell[name]
                elif name in earlier:
                    value = earlier[name]
                    if value is None:
                        continue
                else:
                    value = None
                if value is None or (colon and value == ""):
                    refused.append(key)
                    break
        earlier[key] = _interpolated(text, earlier, shell)
    return refused


def effective_value(key: str, values: Assignments, environ: Mapping[str, str]) -> str | None:
    """What Compose uses for ``key``: the shell's value when it has one (Compose
    prefers it), else the file's as Compose reads it (``file_values``). None when
    neither names it. UnresolvedSetting when the file's is in a form the installer does
    not resolve (``DB_HOST=${POOL_HOST:-pgbouncer}`` was read
    as written)."""
    if key in environ:
        return environ[key]
    resolved = file_values(values, environ)
    if key not in resolved:
        return None
    value = resolved[key]
    if value is None:
        raise UnresolvedSetting(key)
    return value


#: What the stack uses for a pool setting an environment file does not name
#: (docker-compose.yml's defaults; RUN_DB_* also backend/app/core/config.py's).
POOL_DEFAULTS = {
    "WEB_CONCURRENCY": 2,
    "DB_POOL_SIZE": 20,
    "DB_MAX_OVERFLOW": 30,
    "RUN_DB_RESERVED": 2,
    "RUN_DB_MAX_OVERFLOW": 20,
    "CELERY_CONCURRENCY": 4,
    "CELERY_IO_CONCURRENCY": 2,
}
#: The bundled PostgreSQL's connection limit when the file names none
#: (docker-compose.yml, ``POSTGRES_MAX_CONNECTIONS``).
DEFAULT_POSTGRES_CONNECTIONS = 400


def postgres_connections_needed(
    values: Assignments, environ: Mapping[str, str] | None = None
) -> int:
    """Connections the stack may hold on the bundled PostgreSQL at once when it
    connects to it directly (no PgBouncer): every API process's pools at their largest,
    twice (the HA overlay's second API), the run engine's among them; each Celery
    worker slot's sessions (a device sync runs five controller groups at once, each
    with a session of its own) and the scheduler's; ten for the rest (readiness, audit,
    backups, the exporter); three superuser slots. The app connects as the database's
    owner, so no slot can be set aside for the run engine: after a restart every pool
    reconnects at once, and the limit must hold them all."""

    def value(key: str) -> int:
        text = (effective_value(key, values, environ or {}) or "").strip()
        return int(text) if text.isascii() and text.isdigit() else POOL_DEFAULTS[key]

    # Plus the one connection runs keep their actions' results through
    # (backend/app/db/session.py ``result_engine``).
    pools = 1 + sum(
        value(key)
        for key in ("DB_POOL_SIZE", "DB_MAX_OVERFLOW", "RUN_DB_RESERVED", "RUN_DB_MAX_OVERFLOW")
    )
    workers = 5 * (value("CELERY_CONCURRENCY") + value("CELERY_IO_CONCURRENCY")) + 1
    return 2 * value("WEB_CONCURRENCY") * pools + workers + 10 + 3


def backfilled_settings(
    values: Assignments, environ: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Settings an EXISTING environment file gains when it lacks the key and its own
    values say the setting applies: never a secret. A key already in the file, even
    empty, is the operator's. Values are read as Compose reads them
    (``effective_value``, the shell's ``environ`` first); a setting this decides from
    that the installer cannot resolve refuses the upgrade (UnresolvedSetting), with
    the key named and nothing written.

    RUN_DB_NAME: an install pooled through the bundled PgBouncer (``DB_HOST=pgbouncer``:
    Max, and a pooled Pro) from before automation runs had a pool of their own
    (``freesdn_runs`` in docker/pgbouncer/pgbouncer.ini) kept their bookkeeping on the
    main pool after an upgrade, where slow actions' handlers can starve it.
    RESULT_DB_NAME (``freesdn_results``), the pool each finished action's result is
    kept through, is gained the same way, by an install that has RUN_DB_NAME too.

    POSTGRES_MAX_CONNECTIONS: an install connecting straight to the bundled PostgreSQL
    whose own pool settings need more than the default 400 (an upgraded Max without
    PgBouncer needs about a thousand) gets a limit that holds them, rounded up to a
    hundred. A cluster configured for more keeps its own (the PostgreSQL entrypoint
    takes the larger).
    """
    environ = environ or {}
    host = effective_value("DB_HOST", values, environ) or "postgres"
    if host == "pgbouncer":
        return {"RUN_DB_NAME": "freesdn_runs", "RESULT_DB_NAME": "freesdn_results"}
    named = {key for key, _ in (values.items() if isinstance(values, Mapping) else values)}
    if host == "postgres" and "POSTGRES_MAX_CONNECTIONS" not in named and (
        "POSTGRES_MAX_CONNECTIONS" not in environ
    ):
        # A limit the file or the shell names is the operator's: nothing to size (an
        # unresolved pool setting refused an upgrade that keeps it anyway).
        need = postgres_connections_needed(values, environ)
        if need > DEFAULT_POSTGRES_CONNECTIONS:
            return {"POSTGRES_MAX_CONNECTIONS": str(-(-need // 100) * 100)}
    return {}


def _generate(key: str) -> str:
    if key == "SECRET_KEY":
        return secrets.token_urlsafe(48)
    value = "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(32)
    )
    return "admin:" + value if key == "FLOWER_BASIC_AUTH" else value


def public_address(values: Mapping[str, str | None]) -> str:
    """The address to write as PUBLIC_BASE_URL, or "" to leave it: the name (or IP
    address) an operator gave CADDY_SITE_ADDRESS by hand, while PUBLIC_BASE_URL still is
    the default. Agents are sent there, so theirs was wss://localhost, and nothing said so
    (E1131). ``:80`` and a list of addresses name no one host: those are left alone."""
    now, port = values.get("PUBLIC_BASE_URL", ""), values.get("EDGE_HTTPS_PORT", "")
    site = values.get("CADDY_SITE_ADDRESS") or "localhost"
    if now is None or port is None or site == "localhost":
        return ""  # None: written in a form the installer does not read.
    if not re.fullmatch(r"(https?://localhost(:\d+)?/?)?", now):
        return ""
    try:
        validate_origin(site, "")
    except ValueError:
        return ""
    port = port or "8443"  # what docker-compose.yml publishes
    return "https://" + site + (":" + port if port.isdigit() and port != "443" else "")


def configure(
    root: Path, tier: str, dev: bool = False, domain: str = "", email: str = ""
) -> tuple[Path, bool, list[str], list[str]]:
    """Write the environment file. Returns it, whether it is new, the settings it gained
    and what to say about the others: names only, never a value."""
    validate_origin(domain, email)
    if tier not in {"lite", "pro", "max"}:
        raise ValueError("Unknown deployment tier")
    path = root / (".env.dev" if dev else ".env." + tier)
    existing = read_existing(path)
    fresh = existing is None
    content = (
        (root / (path.name + ".example")).read_text(encoding="utf-8")
        if fresh
        else existing[0]
    )
    overrides: dict[str, str] = {}
    if domain:
        overrides = {
            "CADDY_SITE_ADDRESS": domain,
            "EDGE_HTTP_PORT": "80",
            "EDGE_HTTPS_PORT": "443",
            "PUBLIC_BASE_URL": "https://" + domain,
            "FRONTEND_URL": "https://" + domain,
            "CORS_ORIGINS": '["https://' + domain + '"]',
        }
        if email:
            overrides["CADDY_ACME_EMAIL"] = email
    elif fresh and not dev:
        overrides = {
            "CADDY_SITE_ADDRESS": "localhost",
            "PUBLIC_BASE_URL": "https://localhost",
            "CORS_ORIGINS": '["https://localhost"]',
        }
    example = root / (path.name + ".example")
    example_text = example.read_text(encoding="utf-8") if example.is_file() else ""
    backfill = [
        key
        for key in BACKFILLED_SECRETS
        if re.search(r"^" + key + r"=__CHANGE_ME__\s*$", example_text, re.MULTILINE)
    ]
    output = []
    seen = set()
    present = set()
    found: list[tuple[str, str]] = []
    added = []
    try:
        entries = dotenv_entries(content)
    except UnresolvedSetting as unclosed:
        raise ValueError(
            f"{unclosed.args[0]} in {path.name} opens a quoted value that never closes; "
            "Docker Compose cannot read the file either: close the quote and run the "
            "installer again"
        ) from None
    refused = refused_settings([assigned for _, assigned in entries if assigned is not None])
    if refused:
        raise ValueError(
            f"{', '.join(refused)} in {path.name} names a setting that is not set "
            "(${NAME:?...}), and Docker Compose refuses the file: set it, or take the "
            "reference out, and run the installer again. Nothing was changed."
        )
    wrong = malformed_subnets([a for _, a in entries if a is not None], os.environ)
    if wrong:
        raise ValueError(
            f"ALLOWED_CAMERA_SUBNETS in {path.name}: entry {wrong} is not a network. It takes "
            "networks such as 192.168.10.0/24, separated by commas: correct it, or take it "
            "out, and run the installer again. Nothing was changed."
        )
    notes: list[str] = []
    if not fresh:
        values = file_values([a for _, a in entries if a is not None], os.environ)
        overrides = {k: v for k, v in overrides.items() if values.get(k) != v}
        own = "https://" + re.escape(domain) + r"(:\d+)?/?"
        if re.fullmatch(own, values.get("FRONTEND_URL") or "", re.IGNORECASE):
            # --domain was given before (only it writes FRONTEND_URL; PUBLIC_BASE_URL is also
            # set by hand, for the agents): what the file says is the operator's, such as
            # other ports or ``:80`` behind a proxy of their own. A second run with --domain
            # reset all of it without a word (E1112). A default is nobody's choice, and
            # --email is taken as typed.
            template = file_values(dotenv_assignments(example_text), {})
            defaults = {"", "localhost", "https://localhost", '["https://localhost"]'}
            kept = [
                k
                for k in overrides
                if k in values
                and values[k] not in defaults | {template.get(k, "")}
                and k != "CADDY_ACME_EMAIL"
            ]
            overrides = {k: v for k, v in overrides.items() if k not in kept}
            if kept:
                notes.append(
                    f"kept {', '.join(kept)} as set there, which is not what --domain sets "
                    "on a new installation"
                )
        if overrides:
            notes.append("changed for --domain: " + ", ".join(overrides))
        elif not domain and not dev and (address := public_address(values)):
            overrides = {"PUBLIC_BASE_URL": address}
            notes.append("set PUBLIC_BASE_URL to the address in CADDY_SITE_ADDRESS")
    for lines, assigned in entries:
        # ``export KEY=value`` and ``KEY: value`` are KEY to Compose,
        # and a line inside a quoted value is part of it.
        if assigned is None:
            output.extend(lines)
            continue
        key, value = assigned
        present.add(key)
        found.append((key, value))
        written = None
        if "__CHANGE_ME__" in value and (fresh or key in backfill):
            written = key + "=" + _generate(key)
            if not fresh:
                added.append(key)
        if key in overrides:
            written = key + "=" + overrides[key]
            seen.add(key)
        output.extend(lines if written is None else [written])
    for key in backfill:
        if key not in present:
            output.append(key + "=" + _generate(key))
            added.append(key)
    if not fresh:
        try:
            gained = backfilled_settings(found, os.environ)
        except UnresolvedSetting as unresolved:
            # Names only: a value may hold a secret.
            raise ValueError(
                f"{unresolved.args[0]} in {path.name} uses a form the installer cannot "
                "read as Docker Compose does; write it as a plain value (or "
                "${NAME:-value}) and run the installer again"
            ) from None
        for key, value in gained.items():
            if key not in present:
                output.append(key + "=" + value)
                added.append(key)
    output.extend(
        key + "=" + value for key, value in overrides.items() if key not in seen
    )
    write_private(path, "\n".join(output) + "\n", None if fresh else existing[1])
    return path, fresh, added, notes


#: What the app reads as true.
_TRUE = frozenset({"1", "on", "t", "true", "y", "yes"})


def plain_env_notes(
    root: Path, used: str, environ: Mapping[str, str] | None = None
) -> list[str]:
    """What to say about a plain ``.env`` beside ``used``, the file this installation
    reads. Docker Compose is given ``used`` and never opens ``.env``, so a deployment
    whose operator set ADAPTER_READ_ONLY=true there, as the comments said, could still
    change its devices, and nothing said so (E568). Names only: a value may be a secret.
    A name the shell sets is left out, as Compose takes the shell's value."""
    shell = os.environ if environ is None else environ
    try:
        plain = dict(dotenv_assignments((root / ".env").read_text(encoding="utf-8")))
        taken = dict(dotenv_assignments((root / used).read_text(encoding="utf-8")))
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        return [f"There is a .env that could not be read. This installation reads {used}."]
    there, here = file_values(plain, {}), file_values(taken, {})
    names = sorted(
        name
        for name, value in there.items()
        if name not in shell
        and plain[name] != taken.get(name)
        and (value is None or value != (here.get(name) or ""))
    )
    notes = []
    switch = "ADAPTER_READ_ONLY"
    if switch in names and (there[switch] or "").lower() in _TRUE:
        names.remove(switch)
        if (here.get(switch) or "").lower() not in _TRUE:
            notes.append(
                f"{switch}=true in .env has no effect: this installation reads {used}, "
                "where it is not true. To only monitor your devices, set it there and run "
                "./install.sh again with the same options."
            )
    if names:
        notes.append(
            f"This installation reads {used}, not the .env beside it. Set in .env without "
            f"effect: {', '.join(names)}."
        )
    return notes


#: What docker-compose.yml passes to the application since 27.01: the value it uses without
#: the setting, and what it decides. Before, such a line in the tier's file did nothing.
SETTINGS_SINCE_27_01 = {
    "ALLOW_REGISTRATION": ("false", "whether people can create an account by themselves"),
    "RATE_LIMIT_ENABLED": ("true", "whether requests are limited (sign-ins always are)"),
    "RATE_LIMIT_RPM": ("600", "how many requests a minute one user may send"),
    "RATE_LIMIT_BURST": ("120", "how many requests one user may send at once"),
    "ENFORCE_ORG_QUOTAS": ("false", "whether an organization's limits on sites, devices and "
                           "users are applied"),
    "PASSWORD_MIN_LENGTH": ("12", "how long a new password must be"),
    "PASSWORD_REQUIRE_UPPERCASE": ("true", "whether a new password needs a capital letter"),
    "PASSWORD_REQUIRE_LOWERCASE": ("true", "whether a new password needs a small letter"),
    "PASSWORD_REQUIRE_DIGIT": ("true", "whether a new password needs a digit"),
    "PASSWORD_REQUIRE_SPECIAL": ("true", "whether a new password needs a special character"),
    "ACCESS_TOKEN_EXPIRE_MINUTES": ("60", "after how many minutes a session is renewed"),
    "REFRESH_TOKEN_EXPIRE_DAYS": ("14", "after how many days without use a sign-in ends"),
    "REMEMBER_ME_REFRESH_TOKEN_EXPIRE_DAYS": ("30", "the same for a remembered sign-in"),
    "AUDIT_HMAC_KEY": ("", "the key the audit log is signed with"),
    "LLM_GLOBALLY_ENABLED": ("false", "whether AI features may use a language model"),
    "AI_OLLAMA_ALLOW_PRIVATE_HOSTS": ("false", "whether an Ollama on your network may be used"),
    "AI_PROVIDER_PROXY_HOSTS": ("", "proxies in front of an AI provider"),
    "AI_VISION_URL": ("", "where camera pictures go for AI scene labels"),
    "ALLOWED_CAMERA_SUBNETS": ("", "networks a camera may be on besides the usual ones"),
    "BLOCK_PRIVATE_CAMERA_SUBNETS": ("", "whether cameras on private networks are refused"),
    "CAMERA_EVENT_RETENTION_DAYS": ("90", "how many days camera events are kept (older ones "
                                    "are deleted for good)"),
    "NOTIFICATION_ALLOWED_HOSTS": ("", "private hosts notifications may be sent to"),
    "FABRIC_WEBHOOK_SIGNING_SECRET": ("", "the secret outgoing webhooks are signed with"),
    "VAPID_PUBLIC_KEY": ("", "the public key of browser notifications"),
    "VAPID_PRIVATE_KEY": ("", "the private key of browser notifications"),
    "VAPID_SUBJECT": ("mailto:admin@freesdn.local", "the contact of browser notifications"),
    "FREESDN_BACKUP_KEYS_DIR": ("/etc/freesdn/backup-keys", "where backup client keys are"),
    "PLUGIN_PYPI_INDEX_URL": ("https://pypi.org/simple/", "where plugin packages come from"),
    "ENABLE_DOCS": ("true", "whether the API's own documentation is served (never in production)"),
    "READINESS_STRICT_DEPS": ("false", "whether a Valkey or log database fault makes the "
                              "application not ready"),
    "LOG_FORMAT": ("json", "the form of the log lines"),
    "LOGDB_POOL_SIZE": ("10", "how many connections to the log database are kept"),
    "LOGDB_MAX_OVERFLOW": ("15", "how many more it may open"),
}


#: Of these, what something is written with from the first start on. Taken out afterwards it
#: does harm, so the advice for the others is wrong for it.
KEEP_ONCE_USED = {
    "AUDIT_HMAC_KEY": "without it the check of the audit log fails for the 90 days that follow",
}


def newly_used_settings(
    root: Path, used: str, environ: Mapping[str, str] | None = None
) -> list[str]:
    """What to say about settings in ``used`` that apply for the first time with 27.01 and
    differ from the default: written long ago, tried without effect and forgotten, one of
    them opens the registration page or lifts the request limit with an upgrade. A switch or
    a number is shown; any other value may hold a password, so only its name is."""
    shell = os.environ if environ is None else environ
    try:
        assigned = dotenv_assignments((root / used).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []  # ``configure`` refused it, or there is none
    notes = []
    kept = []
    for name, (default, decides) in SETTINGS_SINCE_27_01.items():
        try:
            value = effective_value(name, assigned, shell)
        except UnresolvedSetting:
            value = "?"
        value = (value or "").strip()
        if not value or value == default:
            continue
        if default in ("true", "false") and (value.lower() in _TRUE) == (default == "true"):
            continue
        if name in KEEP_ONCE_USED:
            kept.append(
                f"Set in {used}, and used from now on: {name}, {decides}. Keep it once FreeSDN "
                f"has started with it: {KEEP_ONCE_USED[name]}. If you do not want it, stop the "
                "installer (Ctrl+C) before that start, and take it out then."
            )
            continue
        plain = default in ("true", "false") or default.isdigit()
        if plain and re.fullmatch(r"[A-Za-z0-9]{1,12}", value):
            notes.append(f"  {name}={value} (default: {default}): {decides}")
        else:
            notes.append(f"  {name}: {decides}")
    if notes:
        notes.insert(
            0,
            f"Set in {used}, without effect before 27.01, and used from now on. If you do not "
            "want one of these, take it out and run ./install.sh again:",
        )
    return notes + kept


def malformed_subnets(assignments: Assignments, environ: Mapping[str, str]) -> int:
    """Which entry of ALLOWED_CAMERA_SUBNETS is no network (1 for the first), or 0."""
    try:
        value = effective_value("ALLOWED_CAMERA_SUBNETS", assignments, environ) or ""
    except UnresolvedSetting:
        return 0  # Compose reads it; the application says what is wrong with it.
    for number, entry in enumerate(value.split(","), start=1):
        try:
            if entry.strip():
                ipaddress.ip_network(entry.strip(), strict=False)
        except ValueError:
            return number
    return 0


#: Docker Compose reads this file by itself only where no -f is given.
OVERRIDE = "docker-compose.override.yml"


def compose_files(
    root: Path, dev: bool = False, ha: bool = False, overlays: Sequence[str] = ()
) -> list[str]:
    """The Compose files of the installation in ``root``, in their order. install.sh and
    scripts/selfheal.py both take them from here: with a list of its own, a restart by the
    second undid what the operator's override file had changed through the first."""
    files = ["docker-compose.yml"]
    if dev:
        files.append("docker-compose.dev.yml")
    if ha:
        files.append("docker-compose.ha.yml")
    files += [name for name in overlays if name not in files]
    if (root / OVERRIDE).is_file() and OVERRIDE not in files:
        files.append(OVERRIDE)
    return files


VPN = "docker-compose.vpn.yml"
#: As backend/tailscale-runtime/entrypoint.sh says it.
TAILSCALE_STATE_BACK = (
    "--no-deps --user 0 --cap-add CHOWN --cap-add DAC_READ_SEARCH --entrypoint chown "
    "tailscale -R 1001:1001 /var/lib/tailscale /var/run/tailscale"
)


def _note(root: Path, used: str) -> Path:
    return root / (used + ".overlays")


def remember(root: Path, used: str, files: Sequence[str]) -> None:
    """Note the overlays FreeSDN is started with, beside its environment file ``used``. The
    labels ``more_files`` reads go with the containers: after a stop the next start left the
    VPN out without a word."""
    always = ("docker-compose.yml", "docker-compose.dev.yml", OVERRIDE)
    names = [name for name in files if name not in always]
    note = _note(root, used)
    try:
        if names:
            note.write_text("\n".join(names) + "\n", encoding="utf-8")
        else:
            note.unlink(missing_ok=True)
    except OSError:
        print(f"Cannot write {note.name}: give the same options at every start", file=sys.stderr)


def more_files(root: Path, used: str, files: Sequence[str], project: str = "") -> list[str]:
    """The Compose files this installation was last started with that are not in ``files``:
    as noted by ``remember``, and as Docker keeps them in the labels of the containers, which
    also has those of a stack that was started by hand."""
    if not (root / used).is_file():
        return []  # A first installation.
    listed = ""
    try:
        if _note(root, used).is_file():
            listed = _note(root, used).read_text(encoding="utf-8") + "\n"
        content = (root / used).read_text(encoding="utf-8")
        name = project or env_value(content, "COMPOSE_PROJECT_NAME")
        label = "com.docker.compose.project"
        if name:
            listed += subprocess.run(
                ["docker", "ps", "--all", "--filter", f"label={label}={name}"]
                + ["--format", '{{.Label "' + label + '.config_files"}}'],
                capture_output=True, text=True, timeout=30, check=False,
            ).stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        pass  # No Docker, or a file nobody can read: what follows says so.
    # docker-compose.prod.yml only includes docker-compose.yml.
    known = {re.split(r"[/\\]", f)[-1] for f in files} | {"docker-compose.prod.yml"}
    gone: list[str] = []
    for path in filter(None, (part.strip() for part in re.split(r"[,\n]", listed))):
        file = re.split(r"[/\\]", path)[-1]
        if file in known or not file.endswith((".yml", ".yaml")):
            continue
        known.add(file)
        # One that is nowhere any more was taken away by the operator, which is what the
        # installer says to do with an override that is not wanted.
        if (root / file).exists():
            gone.append(file)
        elif (root / path).exists():
            gone.append(path)
    return gone


def flags_for(files: Sequence[str]) -> str:
    """The options of install.sh and start.sh that name these files."""
    return " ".join("--ha" if f == "docker-compose.ha.yml" else "--overlay " + f for f in files)


def down_arguments(root: Path, used: str, gone: Sequence[str]) -> list[str]:
    """What Compose needs to stop the containers of the files ``gone`` too. The VPN's has a
    profile, which may have been given in the shell of that day only."""
    args = [arg for name in gone for arg in ("-f", name)]
    try:
        listed = env_value((root / used).read_text(encoding="utf-8"), "COMPOSE_PROFILES")
    except (OSError, ValueError):
        listed = ""
    profiles = [name.strip() for name in (listed or "").split(",") if name.strip()]
    if "vpn" not in profiles and any(name.endswith(VPN) for name in gone):
        args += [arg for name in [*profiles, "vpn"] for arg in ("--profile", name)]
    return args


def left_out(root: Path, used: str, files: Sequence[str], project: str = "") -> str:
    """What to say when this run would leave out a Compose file FreeSDN was last started
    with, or "". An upgrade without docker-compose.vpn.yml, or with --ha forgotten, took the
    tunnels or the standby out of the stack and called that a success (E1115)."""
    gone = more_files(root, used, files, project)
    if not gone:
        return ""
    more = down_arguments(root, used, gone)
    compose = ["docker", "compose", *(["-p", project] if project else []), "--env-file", used]
    compose += [arg for name in files for arg in ("-f", name)]
    commands = [[*compose, *more, "down"]]
    if any(name.endswith(VPN) for name in gone):
        # The VPN's container ran as root. Tailscale's own cannot read what it left, and the
        # next start waited six minutes for it and ended with an error (E1279).
        commands.append([*compose, "run", "--rm", *TAILSCALE_STATE_BACK.split()])
    commands.append(["rm", "-f", f"{used}.overlays"])
    profile = (
        f"  ({VPN} needs its profile as well: add vpn to COMPOSE_PROFILES in {used})\n"
        if "--profile" in more
        else ""
    )
    return (
        f"FreeSDN was last started with {', '.join(gone)}, which this run would leave out. "
        f"Nothing was changed.\n  To keep it, run this again with: {flags_for(gone)}\n{profile}"
        f"  To do without it from now on, stop FreeSDN with this (your data stays), then run "
        f"this again:\n    {' && '.join(' '.join(command) for command in commands)}"
    )


#: Names of settings whose value is a secret, and a password inside a URL.
_SECRET_NAME = re.compile(r"SECRET|PASSW|TOKEN|SALT|_KEY$|_AUTH$|PRIVATE")
_URL_PASSWORD = re.compile(r"(://[^/\s:@]*:)[^@\s]+@")


def hide_secrets(text: str, content: str) -> str:
    """``text`` (the end of a log) without the secrets of the environment file ``content``,
    as they are written there and as a URL carries them."""
    try:
        values = file_values(dotenv_assignments(content), os.environ)
    except UnresolvedSetting:
        values = {"SECRET": None}
    found = {v for k, v in values.items() if _SECRET_NAME.search(k)}
    if None in found:
        return "(not shown: a secret in the environment file is in a form that is not read here)\n"
    hidden = {v for v in found if v and len(v) >= 4}
    for value in sorted(hidden | {quote(v, safe="") for v in hidden}, key=len, reverse=True):
        text = text.replace(value, "***")
    return _URL_PASSWORD.sub(r"\1***@", text)


def services_to_build(config: str) -> list[str]:
    """One service for each image to build, from ``docker compose config --format json``.

    Several services run the same image, and each build of it carries its service's name: the
    image was a new one at every run, and every container on it was made anew (E1613). Empty,
    for all of them, when Compose gave nothing to read."""
    try:
        services = json.loads(config)["services"]
        built = {
            str(service.get("image") or name): name
            for name, service in sorted(services.items(), reverse=True)
            if service.get("build") is not None
        }
    except (ValueError, KeyError, TypeError, AttributeError):
        return []
    return sorted(built.values())


#: The ways to find targets that our Prometheus is built with (docker/Dockerfile.prometheus).
PROMETHEUS_FINDS_BY = frozenset({"static", "file", "http", "dns"})


def removed_target_searches(config: str, root: Path) -> list[str]:
    """What the operator has to change before our Prometheus reads its file again (E1782).

    It no longer has the searches of clouds and clusters, and with one of them in its file it
    does not start. Read from Compose's JSON config, as another file may be mounted; without
    that the file of the release."""
    try:
        service = json.loads(config)["services"].get("prometheus") or {}
        dockerfile = str((service.get("build") or {}).get("dockerfile"))
        if not dockerfile.endswith("Dockerfile.prometheus"):
            return []
        # The option and its path are one word or two (E1789).
        words = [str(w) for w in (service.get("entrypoint") or []) + (service.get("command") or [])]
        read = ["/etc/prometheus"]
        for place, word in enumerate(words):
            option, _, path = word.partition("=")
            if option == "--config.file":
                read += [path] if path else words[place + 1 : place + 2]
        mounted = [
            Path(volume["source"]) for volume in service.get("volumes") or []
            if volume.get("type") == "bind"
            and any(
                f"{volume['target']}/".startswith(f"{path}/")
                or f"{path}/".startswith(f"{volume['target']}/")
                for path in read
            )
        ]
    except (ValueError, KeyError, TypeError, AttributeError):
        mounted = [root / "docker/prometheus/prometheus.yml"]
    said = []
    for source in mounted:
        # Not Path.is_dir(): before Python 3.14 that raises where this user may not look.
        folder = os.path.isdir(source)
        for path in sorted(source.rglob("*.y*ml")) if folder else [source]:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                print(
                    f"WARNING: {path} cannot be read by this user. If it finds targets through a "
                    "cloud or a cluster, Prometheus will not start: that is no longer built in.",
                    file=sys.stderr,
                )
                continue
            text = re.sub(r"(^|\s)#.*", "", text, flags=re.MULTILINE)
            used = set(re.findall(r"""(?:^|[\s{,"'-])(\w+)_sd_configs["']?\s*:""", text))
            gone = ", ".join(f"{name}_sd_configs" for name in sorted(used - PROMETHEUS_FINDS_BY))
            if gone:
                said.append(
                    f"{path} finds targets with {gone}, "
                    "which the Prometheus of FreeSDN no longer has: use static_configs, "
                    "file_sd_configs, http_sd_configs or dns_sd_configs there, or take that part "
                    "out and run a Prometheus of your own for it, then start the installer again."
                    + (" If nothing reads that file, move it out of the folder." if folder else "")
                )
    return said


#: Free memory (MB) that building all images at once may take: about 7,000 on Pro.
_MEMORY_TO_BUILD_AT_ONCE = 10_000
#: The largest image alone takes about 1,800, most of it for four Go compilers side by side.
_MEMORY_FOR_FOUR_COMPILERS = 3_000
#: Disk (GB) that the first build of a version may take beside the images in use.
_DISK_TO_BUILD = {"lite": 20, "pro": 25, "max": 25}


def free_memory_mb(meminfo: str) -> int | None:
    """What Linux can still give (``/proc/meminfo``), or None where it does not say."""
    found = re.search(r"^MemAvailable:\s+(\d+) kB$", meminfo, re.MULTILINE)
    return int(found[1]) // 1024 if found else None


def room_to_build(tier: str, memory_mb: int | None, disk_gb: int | None) -> list[str]:
    """What the operator should know before the images are built; the installer builds them one
    after another when the first line says so (E1782)."""
    said = []
    if memory_mb is not None and memory_mb < _MEMORY_TO_BUILD_AT_ONCE:
        said.append(
            f"{memory_mb} MB of memory is free. That may not do for all images at once, so they "
            "are built one image after another. It takes longer."
        )
        if memory_mb < _MEMORY_FOR_FOUR_COMPILERS:
            said[0] += " Go programs are built with one compiler at a time."
    needed = _DISK_TO_BUILD.get(tier, 20)
    if disk_gb is not None and disk_gb < needed:
        said.append(
            f"{disk_gb} GB is free on Docker's disk. The first build of a version can take up to "
            f"{needed} GB, and a full disk stops the databases too. 'docker system df' shows what "
            "Docker keeps; 'docker builder prune' removes its build cache, also that of other "
            "software built on this machine. To do that first, stop here with Ctrl+C."
        )
    return said


def _measured_room(docker_folder: str) -> tuple[int | None, int | None]:
    try:
        memory = free_memory_mb(Path("/proc/meminfo").read_text(encoding="utf-8"))
    except OSError:
        memory = None
    try:
        disk = shutil.disk_usage(docker_folder).free // 1024**3 if docker_folder else None
    except OSError:
        disk = None
    return memory, disk


#: What the containers read of a release: the images are built from these folders, and settings
#: are mounted from them.
_READ_BY_CONTAINERS = ("backend", "docker", "frontend", "observability", "scripts")
#: Never opened: the operator's certificates, and in a folder without git what may be a key.
_CLOSED_FOLDERS = ("docker/ssl", "docker/certbot")
_MAY_BE_A_KEY = re.compile(
    r"\.env.*|.*\.(pem|key|keystore|p12|pfx|asc|gpg|secret)", re.IGNORECASE
)


def _release_files(root: Path) -> list[Path]:
    """The files of the release in those folders, by git's list; of a downloaded archive
    everything there that is not named like a key. Nothing when that was unpacked under an
    ordinary umask: what is private there is so because somebody made it."""
    try:
        listed = subprocess.run(
            ["git", "ls-files", "-z", "--", *_READ_BY_CONTAINERS],
            cwd=root, capture_output=True, check=False, timeout=60,
        )
        names = [os.fsdecode(name) for name in listed.stdout.split(b"\0") if name]
        if listed.returncode != 0:
            names = []
    except (OSError, subprocess.SubprocessError):
        names = []
    if names:
        return [root / name for name in names]
    found: list[Path] = []
    # An archive is unpacked in one go: this file of it has the rights that all of it got.
    readable = (root / "scripts/install_config.py").stat().st_mode & 0o044 == 0o044
    if readable and not (root / ".git").exists():  # there git lists nothing to another user
        return found
    for top in _READ_BY_CONTAINERS:
        for folder, below, files in os.walk(root / top):
            if "node_modules" in below:  # no part of a release, and large
                below.remove("node_modules")
            found += [Path(folder, name) for name in files if not _MAY_BE_A_KEY.fullmatch(name)]
    return found


def open_release_files(root: Path) -> tuple[int, int]:
    """Let everybody on this host read the release's own files, as an ordinary umask does; how
    many needed it, and how many could not be changed.

    Unpacked or pulled under a strict one (077, on a hardened host) only their owner can read
    them. The containers run as users of their own: Valkey stopped at once, because it could
    not open its settings, and nothing said why (E1756).
    """
    closed = [root / name for name in _CLOSED_FOLDERS]
    tops = [root / name for name in _READ_BY_CONTAINERS]
    paths: set[Path] = set()
    for path in _release_files(root):
        if not any(folder in path.parents for folder in closed):
            paths.add(path)
            paths.update(f for f in path.parents if f in tops or any(t in f.parents for t in tops))
    opened = left = 0
    for path in sorted(paths):
        try:
            info = path.lstat()
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                continue
            mode = stat.S_IMODE(info.st_mode)
            wanted = mode | (0o555 if mode & 0o100 else 0o444)
            if wanted != mode:
                path.chmod(wanted)
                opened += 1
        except FileNotFoundError:
            continue
        except OSError:
            left += 1
    return opened, left


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", choices=("lite", "pro", "max"), default="lite")
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--domain", default="")
    parser.add_argument("--email", default="")
    parser.add_argument(
        "--plain-env-notes",
        action="store_true",
        help="change nothing; say what a plain .env beside the installation's file sets",
    )
    parser.add_argument(
        "--newly-used-settings",
        action="store_true",
        help="change nothing; list settings of the file that had no effect before 27.01",
    )
    parser.add_argument(
        "--compose-files", action="store_true", help="change nothing; list the Compose files"
    )
    parser.add_argument("--ha", action="store_true", help="with --compose-files: the HA overlay")
    parser.add_argument(
        "--overlay", action="append", default=[], help="with --compose-files: one more file"
    )
    parser.add_argument(
        "--check-running", action="store_true",
        help="change nothing; exit 3 if FreeSDN was started with a Compose file not named here",
    )
    parser.add_argument(
        "--remember", action="store_true",
        help="note the overlays named here for the next run; change nothing else",
    )
    parser.add_argument(
        "--hide-secrets", action="store_true",
        help="change nothing; copy the input to the output without the file's secrets",
    )
    parser.add_argument(
        "--services-to-build", action="store_true",
        help="change nothing; read Compose's JSON config, name one service for each image",
    )
    parser.add_argument(
        "--removed-target-searches", action="store_true",
        help="change nothing; read Compose's JSON config, say what our Prometheus cannot read",
    )
    parser.add_argument(
        "--room-to-build", action="store_true",
        help="change nothing; read Docker's folder, say what is short for building the images",
    )
    parser.add_argument(
        "--open-release-files", action="store_true",
        help="let the containers read the files of the release; change nothing else",
    )
    args = parser.parse_args()
    if args.open_release_files:
        opened, left = open_release_files(Path.cwd())
        if opened:
            print(
                f"{opened} files and folders of the release were private to one user (a strict "
                "umask); the containers can read them now. Settings with secrets stay private."
            )
        if left:
            print(
                f"WARNING: {left} files of the release cannot be read by the containers, and "
                "this user may not change that. Run this installer as their owner."
            )
        return
    if args.services_to_build:
        print("\n".join(services_to_build(sys.stdin.buffer.read().decode("utf-8", "replace"))))
        return
    if args.removed_target_searches:
        config = sys.stdin.buffer.read().decode("utf-8", "replace")
        print("\n".join(removed_target_searches(config, Path.cwd())))
        return
    if args.room_to_build:
        print("\n".join(room_to_build(args.tier, *_measured_room(sys.stdin.read().strip()))))
        return
    used = ".env.dev" if args.dev else ".env." + args.tier
    files = compose_files(Path.cwd(), args.dev, args.ha, args.overlay)
    for name in args.overlay:
        if not Path(name).is_file():
            parser.exit(3, f"--overlay: there is no {name} in this folder\n")
    if args.check_running:
        said = left_out(Path.cwd(), used, files)
        parser.exit(3 if said else 0, said + "\n" if said else "")
    if args.remember:
        remember(Path.cwd(), used, files)
        return
    if args.hide_secrets:
        content = Path(used).read_text(encoding="utf-8")
        print(hide_secrets(sys.stdin.buffer.read().decode("utf-8", "replace"), content), end="")
        return
    if args.plain_env_notes:
        print("\n".join(plain_env_notes(Path.cwd(), used)))
        return
    if args.newly_used_settings:
        print("\n".join(newly_used_settings(Path.cwd(), used)))
        return
    if args.compose_files:
        print("\n".join(files))
        return
    try:
        path, fresh, added, notes = configure(
            Path.cwd(), args.tier, args.dev, args.domain, args.email
        )
    except (OSError, UnicodeError, ValueError) as exc:
        # Do not include file contents, supplied values or exception repr in logs.
        parser.exit(
            3,
            "Configuration refused: "
            + (
                str(exc)
                if isinstance(exc, ValueError)
                else "cannot safely read or write the environment file"
            )
            + "\n",
        )
    print(
        f"{path.name}: {'generated with random secrets' if fresh else 'existing credentials preserved'}; permissions 0600"
    )
    if added:
        # Names only: generated values never reach the installer's output.
        print(f"{path.name}: added missing {', '.join(added)}")
    for note in notes:
        print(f"{path.name}: {note}")
    if not args.dev:
        try:
            key_state = ensure_backup_key_placeholder(Path.cwd(), path)
        except OSError:
            key_state = "unmanaged"
        key_path = None
        if key_state in ("missing", "directory"):
            # Read as the placeholder check read it just before: it resolves.
            key_path = env_value(path.read_text(encoding="utf-8"), "BACKUP_GPG_PUBLIC_KEY_PATH")
        if key_state == "missing":
            print(
                f"Database backups are OFF until a GPG public key is in {key_path}. "
                f"Run ./scripts/backup-keygen.sh --env-file {path.name} after the stack is up."
            )
        elif key_state == "directory":
            print(
                f"WARNING: {key_path} is a directory (Docker created it). Database backups "
                f"stay OFF until it is removed (sudo rmdir {key_path}) and "
                "./scripts/backup-keygen.sh is run."
            )
    if args.domain and re.fullmatch(r"[0-9.]+", args.domain):
        print("HTTPS for this IP address configured, with a certificate from Caddy's internal CA.")
    elif args.domain:
        print(
            "HTTPS origin configured; DNS and inbound ports 80/443 must be provisioned separately."
        )
    elif fresh and not args.dev:
        print(
            "Local HTTPS selected. Configure a production DNS hostname before exposing the service."
        )


if __name__ == "__main__":
    main()
