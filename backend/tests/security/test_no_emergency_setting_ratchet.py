# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""No adapter and no VoIP code names an emergency calling setting (E567).

FreeSDN never touches those settings (project rule). The FreePBX client had the emergency
caller ID in both of its field lists, so a staged extension change could set it. The only
places left are the refusals: the words they look for, what they tell the operator, and the
one read that keeps FreeSDN off an extension that has an emergency caller ID (E587).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from app.adapters.freepbx import rest_client
from app.modules.voip.provisioning import PHONE_EMERGENCY_REFUSED

APP = Path(__file__).resolve().parents[2] / "app"
CLIENT = "adapters/freepbx/rest_client.py"


def _names(text: str) -> bool:
    plain = re.sub(r"[^a-z0-9]", "", text.lower())
    return "emergency" in plain or "e911" in plain


def _found(source: str) -> set[str]:
    """Each text and keyword name in the code that has the word: docstrings aside."""
    tree = ast.parse(source)
    docs = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body
        and isinstance(node.body[0], ast.Expr)
    }
    texts = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs
    }
    names = {node.arg for node in ast.walk(tree) if isinstance(node, ast.keyword) and node.arg}
    return {text for text in texts | names if _names(text)}


def test_the_freepbx_client_sends_no_emergency_field() -> None:
    client = rest_client.FreePBXRestClient
    sent = {*client._EXTENSION_INPUT_FIELDS, *client._EXTENSION_INPUT_ALIASES}
    assert sent and [field for field in sorted(sent) if _names(field)] == []


def test_no_adapter_or_voip_code_names_an_emergency_setting() -> None:
    files = [
        *(APP / "adapters").rglob("*.py"),
        *(APP / "modules" / "voip").rglob("*.py"),
        *(APP / "services").glob("adapter_freepbx*.py"),
        *(APP / "api" / "v1" / "endpoints").glob("adapter_freepbx*.py"),
    ]
    assert len(files) > 100
    found = {
        (path.relative_to(APP).as_posix(), text)
        for path in files
        for text in _found(path.read_text(encoding="utf-8"))
    }
    refusal = {"emergency", "e911", rest_client.EMERGENCY_REFUSED}
    refusal |= {rest_client._EMERGENCY_CID, rest_client.EXTENSION_HAS_EMERGENCY_CID}
    assert found == {(CLIENT, text) for text in refusal} | {
        ("modules/voip/provisioning.py", PHONE_EMERGENCY_REFUSED)
    }


def test_the_emergency_caller_id_is_read_by_the_refusal_alone() -> None:
    """E587: one function names the field, and it only asks."""
    client = ast.parse((APP / CLIENT).read_text(encoding="utf-8"))
    users = [
        node
        for node in ast.walk(client)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(isinstance(n, ast.Name) and n.id == "_EMERGENCY_CID" for n in ast.walk(node))
    ]
    assert [node.name for node in users] == ["_refuse_with_an_emergency_cid"]
    assert "mutation" not in ast.unparse(users[0])


def test_freepbxs_extension_update_is_never_sent() -> None:
    """E587: ``updateExtension`` clears the emergency caller ID, the SIP secret and the
    caller ID of the extension it changes, whatever is sent."""
    sent = [
        path.relative_to(APP).as_posix()
        for path in APP.rglob("*.py")
        if re.search(r"updateExtension(Input|\s*\()", path.read_text(encoding="utf-8"))
    ]
    assert sent == []


def test_the_scan_sees_every_way_to_send_one() -> None:
    for code in (
        'x = {"emergency_cid": 1}',
        'x = {"emergencyCid"}',
        "x = dict(emergencycid=1)",
        'x["E911-Number"] = 1',
        'q = "mutation { update(emergencyCid: 1) }"',
        'q = f"emergency_{x}"',
    ):
        assert _found(code), code
    assert not _found('"""Nothing about emergency settings."""')


def test_the_refusal_knows_every_spelling() -> None:
    for payload in (
        {"emergencycid": 1},
        {"EmergencyCid": None},
        {"emergency-cid": ""},
        {"a": {"b": [{"e911_enable": True}]}},
    ):
        assert rest_client.names_emergency_setting(payload), payload
    for payload in ({"name": "Emergency exit", "rows": ["emergency"], "n": 1}, None):
        assert not rest_client.names_emergency_setting(payload), payload
