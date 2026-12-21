#!/usr/bin/env python3
"""Print what Docker Compose uses for one key of an environment file.

``python3 scripts/env_value.py <env-file> <KEY>`` prints the value, the shell's
first, else the file's read as Compose reads it (``install_config.env_value``: a
quoted value across lines, an inline comment, ``KEY: value``, references), and
nothing for a key neither names. It exits 3, naming the key and the file, for a
value in a form the installer does not read as Compose does, and for a file it
cannot read. The shell helpers read their settings through it: a line-by-line grep
took a line inside a multiline quoted value for an assignment.
"""

from __future__ import annotations

import sys
from pathlib import Path

from install_config import UnresolvedSetting, env_value


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: env_value.py <env-file> <KEY>", file=sys.stderr)
        return 2
    path, key = Path(argv[1]), argv[2]
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        print(f"cannot read {path.name}", file=sys.stderr)
        return 3
    try:
        value = env_value(content, key)
    except UnresolvedSetting as unresolved:
        # Names only: a value may hold a secret.
        print(
            f"{unresolved.args[0]} in {path.name} uses a form the installer cannot read "
            "as Docker Compose does (a quote that never closes, or a reference it does "
            "not resolve); write it as a plain value and run this again",
            file=sys.stderr,
        )
        return 3
    if value:
        sys.stdout.write(value)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
