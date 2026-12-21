// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * `{{count}}` reads in the reader's number format; IDs, ports, VLANs and years stay raw. A real i18next instance
 * with the production formatter and options; only the strings are local to the test.
 */
import i18next from 'i18next';
import { describe, expect, it } from 'vitest';
import { countFormatter, formatInterpolation } from '../i18nCountFormatter';

async function instance(lng: string) {
  const i = i18next.createInstance();
  await i.use(countFormatter).init({
    lng,
    resources: {
      [lng]: {
        translation: {
          states: '{{count}} states',
          states_one: '{{count}} state',
          vlan: 'VLAN {{id}} on port {{port}} since {{year}}',
          both: '{{count}} entries in VLAN {{id}}',
          missing: 'Showing {{count}} rows',
          named: '{{value, number}} bytes',
          histogram: '{{events}} events / {{errors}} errors',
          port: 'Port {{n}} on VLAN {{vlanId}}: {{value}}',
        },
      },
    },
    interpolation: { escapeValue: false, alwaysFormat: true },
  });
  return i;
}

describe('count formatting', () => {
  it('groups digits in the count by locale and still picks the plural form', async () => {
    const en = await instance('en');
    expect(en.t('states', { count: 2184 })).toBe('2,184 states');
    expect(en.t('states', { count: 1 })).toBe('1 state');
    expect((await instance('es')).t('states', { count: 12345 })).toBe('12.345 states');
    expect((await instance('zh')).t('states', { count: 12345 })).toBe('12,345 states');
  });

  it('leaves every other placeholder raw', async () => {
    const en = await instance('en');
    expect(en.t('vlan', { id: 1001, port: 8080, year: 2026 })).toBe('VLAN 1001 on port 8080 since 2026');
    expect(en.t('both', { count: 1500, id: 1001 })).toBe('1,500 entries in VLAN 1001');
  });

  it('formats placeholders that only hold quantities, and nothing that can label one thing', async () => {
    expect((await instance('en')).t('histogram', { events: 6344, errors: 1336 })).toBe('6,344 events / 1,336 errors');
    expect((await instance('es')).t('histogram', { events: 16344, errors: 336 })).toBe('16.344 events / 336 errors');
    expect((await instance('en')).t('port', { n: 1001, vlanId: 1001, value: 4096 })).toBe('Port 1001 on VLAN 1001: 4096');
  });

  it('passes through a count that is not a finite number', async () => {
    const en = await instance('en');
    expect(en.t('states', { count: '2184' as unknown as number })).toBe('2184 states');
    expect(formatInterpolation(Number.NaN, undefined, 'en', { interpolationkey: 'count' })).toBeNaN();
    expect(formatInterpolation(undefined, undefined, 'en', { interpolationkey: 'count' })).toBeUndefined();
  });

  it('formats a placeholder that names the number format', async () => {
    expect((await instance('en')).t('named', { value: 65536 })).toBe('65,536 bytes');
  });
});
