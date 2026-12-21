#!/usr/bin/env python3
"""Create or update installer configuration without exposing or rotating secrets.

Run from the installation directory. Only regular, singly linked files owned by
the invoking account may be updated. Existing credentials are preserved; all
writes use mode 0600, including under a permissive caller umask.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import stat
import string
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING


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


def configure(
    root: Path, tier: str, dev: bool = False, domain: str = "", email: str = ""
) -> tuple[Path, bool, list[str]]:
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
    return path, fresh, added


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", choices=("lite", "pro", "max"), default="lite")
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--domain", default="")
    parser.add_argument("--email", default="")
    args = parser.parse_args()
    try:
        path, fresh, added = configure(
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
