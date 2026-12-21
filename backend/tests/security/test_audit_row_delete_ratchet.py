# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""No test may delete audit rows or rewrite the chain state in the shared database.

Audit rows are appended to a signed hash chain; ``audit.audit_chain_state``
remembers the tail. Tests that commit through the application (plugins, auth,
backup vault) legitimately leave audit rows in the shared test database. Fifteen
of them then deleted "their" rows in cleanup, so the newest row no longer
matched the authenticated tail and every later audited write in the same run
failed with "Audit tail differs from authenticated state" (8 unrelated "is
audited" tests in the 26.12.0 suite, passing alone). Audit rows outlive their
users and organizations in production too; leave them.

Tests that need to tamper with the chain do it in the owned scratch database
of ``tests/security/audit_integrity/conftest.py`` (``isolated_audit_database``,
``isolated_audit_module_database``), which is reset after each case.
"""

import re
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
THIS = Path(__file__).resolve()
OWNED_DATABASE = re.compile(
    r"\b(isolated_audit_module_database|isolated_audit_database|owned_empty_audit_database)\b"
)
TAMPERING = [
    re.compile(r"\bdelete\(\s*AuditLogRecord\b"),
    re.compile(r"\b(update|delete)\(\s*AuditChainState\b"),
    re.compile(
        r"\b(DELETE\s+FROM|TRUNCATE(\s+TABLE)?|UPDATE|DROP\s+TABLE(\s+IF\s+EXISTS)?)\s+"
        r"audit\.(audit_logs|audit_chain_state)\b",
        re.IGNORECASE,
    ),
]


def offenders(root: Path) -> list[str]:
    found = []
    for path in sorted(root.rglob("*.py")):
        if path.resolve() == THIS or "audit_integrity" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        if OWNED_DATABASE.search(text):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if any(pattern.search(line) for pattern in TAMPERING):
                found.append(f"{path.relative_to(root.parent)}:{number}: {line.strip()[:90]}")
    return found


def test_no_shared_database_test_deletes_audit_rows_or_chain_state():
    assert not offenders(TESTS), (
        "these lines break the shared audit chain for every later test; leave audit rows "
        "in place or use the owned audit database:\n" + "\n".join(offenders(TESTS))
    )


def test_the_ratchet_sees_each_form(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_bad.py").write_text(
        "await s.execute(delete(AuditLogRecord).where(x))\n"
        "await s.execute(text('DELETE FROM audit.audit_logs'))\n"
        "await s.execute(text('truncate table audit.audit_chain_state'))\n"
        "await s.execute(update(AuditChainState).values(revision=0))\n",
        encoding="utf-8",
    )
    (tests / "test_owned.py").write_text(
        "pytestmark = pytest.mark.usefixtures('isolated_audit_module_database')\n"
        "await s.execute(delete(AuditLogRecord))\n",
        encoding="utf-8",
    )
    (tests / "test_reads.py").write_text(
        "select(AuditLogRecord).where(AuditLogRecord.actor_id == a)\n", encoding="utf-8"
    )
    assert [line.split(":")[1] for line in offenders(tests)] == ["1", "2", "3", "4"]
