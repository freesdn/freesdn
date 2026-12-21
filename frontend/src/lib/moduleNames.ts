// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import type { ModuleManifest } from '@/stores/moduleStore';

/**
 * Module names come from the backend's module manifests, in English, so the Modules pages showed every name in
 * English in Spanish and Chinese. A module's name is a label, keyed by its id (`common:moduleNames.<id>`); a module
 * the locale files do not know (a plugin, a new module) keeps the backend's name. Descriptions stay as the backend
 * sends them: they state what a module can do, and a translated copy would go stale when that changes.
 */
export function useModuleNames(modules: ModuleManifest[]): ModuleManifest[] {
  const { t, i18n } = useTranslation('common');
  const language = i18n.language;
  return useMemo(
    () => modules.map((m) => ({ ...m, name: t(`moduleNames.${m.id}`, { defaultValue: m.name, lng: language }) })),
    [modules, t, language],
  );
}
