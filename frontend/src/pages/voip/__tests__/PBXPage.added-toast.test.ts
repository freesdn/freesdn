// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Adding a PBX saves its record; FreeSDN connects to it later, from the PBX page's "Test connection". Until 2026-12-08
 * the add toast said "{{name}} has been connected successfully." before anything had connected. (The gateway wizard's
 * "connected" toast is kept: it cannot reach its add step without a passing connection test.)
 */
import { expect, it } from 'vitest';
import en from '../../../../public/locales/en/voip.json';
import es from '../../../../public/locales/es/voip.json';
import zh from '../../../../public/locales/zh/voip.json';
import pbxPage from '../PBXPage.tsx?raw';

it('the add toast says the PBX is added and not yet connected, in every language', () => {
  expect(en.PBXPage.toasts.added.description).toBe('{{name}} is added. FreeSDN has not connected to it yet: open it and test the connection.');
  expect(es.PBXPage.toasts.added.description).not.toMatch(/conectado correctamente/);
  expect(zh.PBXPage.toasts.added.description).toContain('尚未连接');
  for (const d of [en, es, zh]) expect(d.PBXPage.toasts.added.description).toContain('{{name}}');
});

it('the toast follows a create that only saves the record', () => {
  expect(pbxPage).toMatch(/mutationFn: \(data: any\) => [^\n]*voipApi\.createPBX\(data, confirmed\)\),[\s\S]{0,340}PBXPage\.toasts\.added\.description/);
});
