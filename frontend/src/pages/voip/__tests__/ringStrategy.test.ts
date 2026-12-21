// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import i18n from 'i18next';
import en from '../../../../public/locales/en/voip.json';
import es from '../../../../public/locales/es/voip.json';
import { ringStrategyLabel } from '../ringStrategy';

describe('ringStrategyLabel', () => {
  it('names FreePBX ring group and queue strategies', async () => {
    const inst = i18n.createInstance();
    await inst.init({ lng: 'en', resources: { en: { voip: en }, es: { voip: es } }, ns: ['voip'] });
    const t = inst.t;
    expect(ringStrategyLabel(t, 'ringall')).toBe('Ring all');
    expect(ringStrategyLabel(t, 'ringall-prim')).toBe('Ring all (primary)');
    expect(ringStrategyLabel(t, 'leastrecent')).toBe('Least recent');
    expect(ringStrategyLabel(t, undefined)).toBe('Ring all');
    expect(ringStrategyLabel(t, 'brand_new')).toBe('Brand new');
    await inst.changeLanguage('es');
    expect(ringStrategyLabel(inst.t, 'rrmemory')).toBe('Rotativo con memoria');
  });
});
