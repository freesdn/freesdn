// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Module names come from the backend manifests in English, so the Modules pages showed them in English in Spanish
 * and Chinese (locale pass of 2026-12-19, /settings/modules). They now read from common:moduleNames by module id;
 * an unknown module keeps the backend's name.
 */
import type { ReactNode } from 'react';
import { renderHook } from '@testing-library/react';
import { createInstance } from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { beforeAll, expect, it } from 'vitest';
import en from '../../../public/locales/en/common.json';
import es from '../../../public/locales/es/common.json';
import zh from '../../../public/locales/zh/common.json';
import type { ModuleManifest } from '@/stores/moduleStore';
import { useModuleNames } from '../moduleNames';

const i18n = createInstance();
beforeAll(async () => {
  await i18n.init({ lng: 'en', fallbackLng: 'en', defaultNS: 'common', resources: { en: { common: en }, es: { common: es }, zh: { common: zh } },
    interpolation: { escapeValue: false }, react: { useSuspense: false } });
});
const wrapper = ({ children }: { children: ReactNode }) => <I18nextProvider i18n={i18n}>{children}</I18nextProvider>;
const MODULES = [
  { id: 'cameras', name: 'Video surveillance' },
  { id: 'access_control', name: 'Access control' },
  { id: 'acme_plugin', name: 'Acme widgets' },
] as ModuleManifest[];

it.each([
  ['en', ['Video surveillance', 'Access control']],
  ['es', ['Videovigilancia', 'Control de acceso']],
  ['zh', ['视频监控', '门禁控制']],
])('names modules in %s, keeping the backend name for an unknown one', async (lng, names) => {
  await i18n.changeLanguage(lng);
  const { result } = renderHook(() => useModuleNames(MODULES), { wrapper });
  expect(result.current.map((m) => m.name)).toEqual([...names, 'Acme widgets']);
  expect(result.current[0].id).toBe('cameras');
});

it('has a name for every module the backend ships, in every language', () => {
  const ids = ['access_control', 'ai', 'backup', 'cameras', 'collector', 'firewall', 'gateway', 'hypervisor', 'network', 'storage', 'voip'];
  for (const locale of [en, es, zh] as Array<{ moduleNames: Record<string, string> }>) expect(Object.keys(locale.moduleNames).sort()).toEqual(ids);
});
