# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The setup wizard's module list and Settings > Modules name a module the same way.

The setup step keeps its own catalogue (``SetupService.get_available_modules``)
while Settings > Modules shows each manifest's ``name``. The two had drifted: the
wizard offered "Backup & Restore" for the module Settings called "Configuration
Backup", and both screens used title case where the UI writes sentence case.
Sentence case keeps capitals for the first word and for product names only.
"""

from __future__ import annotations

import importlib
import inspect
from pathlib import Path

import app.modules as modules_pkg
from app.modules.base import BaseModule
from app.modules.manifest import ModuleManifest
from app.setup.service import SetupService

# Words that keep their capitals inside a name: product names and acronyms.
_PROPER_WORDS = {"AI", "VoIP"}


def _manifests() -> dict[str, ModuleManifest]:
    found: dict[str, ModuleManifest] = {}
    root = Path(modules_pkg.__file__).parent
    for module_file in sorted(root.glob("*/module.py")):
        module_id = module_file.parent.name
        loaded = importlib.import_module(f"app.modules.{module_id}.module")
        for _, cls in inspect.getmembers(loaded, inspect.isclass):
            if issubclass(cls, BaseModule) and cls is not BaseModule:
                manifest = cls.get_manifest()
                if manifest.id == module_id:
                    found[module_id] = manifest
    return found


def _sentence_case_problems(name: str) -> list[str]:
    return [word for word in name.split()[1:] if word[:1].isupper() and word not in _PROPER_WORDS]


def test_every_module_directory_has_a_manifest() -> None:
    manifests = _manifests()
    root = Path(modules_pkg.__file__).parent
    assert set(manifests) == {p.parent.name for p in root.glob("*/module.py")}


def test_setup_names_each_module_as_its_manifest_does() -> None:
    manifests = _manifests()
    options = SetupService(db=None).get_available_modules()  # type: ignore[arg-type]
    assert options, "the setup step offers no modules"
    for option in options:
        assert option.id in manifests, f"setup offers {option.id!r}, which has no module"
        assert option.name == manifests[option.id].name, option.id


def test_module_names_use_sentence_case() -> None:
    for module_id, manifest in _manifests().items():
        assert not _sentence_case_problems(manifest.name), (module_id, manifest.name)
        assert manifest.name[:1].isupper(), (module_id, manifest.name)


def test_the_sentence_case_check_catches_title_case() -> None:
    assert _sentence_case_problems("Network Management") == ["Management"]
    assert _sentence_case_problems("VoIP and telephony") == []
    assert _sentence_case_problems("AI assistant") == []
