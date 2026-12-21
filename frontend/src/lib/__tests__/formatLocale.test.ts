// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Numbers and dates follow the app's language, keeping the browser's regional variant of it, and no code formats
 * with the browser's language by leaving the locale out (`toLocaleString()` wrote "6,091" on a Spanish page).
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { formatDateTime, formatLocale } from '../formatLocale';

const sources = import.meta.glob(['/src/**/*.{ts,tsx}', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

function browser(...languages: string[]) {
  vi.spyOn(navigator, 'languages', 'get').mockReturnValue(languages);
}

afterEach(() => vi.restoreAllMocks());

describe('formatLocale', () => {
  it("keeps the browser's regional variant of the app language", () => {
    browser('en-GB', 'en');
    expect(formatLocale('en')).toBe('en-GB');
    expect(new Date(Date.UTC(2026, 11, 5, 12)).toLocaleDateString(formatLocale('en'), { timeZone: 'UTC' })).toBe('05/12/2026');
  });

  it('uses the app language when the browser speaks another one', () => {
    browser('en-US');
    expect(formatLocale('es')).toBe('es');
    expect((6091).toLocaleString(formatLocale('es'))).toBe('6091');
    expect((42637).toLocaleString(formatLocale('es'))).toBe('42.637');
    browser('fr-FR');
    expect(formatLocale('en')).toBe('en');
  });

  it('picks the first matching browser language and falls back to English', () => {
    browser('de-DE', 'zh-TW', 'zh-CN');
    expect(formatLocale('zh')).toBe('zh-TW');
    expect(formatLocale('pt')).toBe('en');
  });

  it('is what code formats with: no toLocale*String or Intl call leaves the locale out', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(300);
    const bare = /\.toLocale(?:String|DateString|TimeString)\(\s*(?:\)|undefined\b)|new Intl\.\w+\(\s*(?:\)|undefined\b)/;
    const offenders = Object.entries(sources)
      .filter(([file]) => !file.endsWith('/lib/formatLocale.ts'))
      .flatMap(([file, text]) =>
        text.split('\n').flatMap((line, i) => (bare.test(line) ? [`${file}:${i + 1}: ${line.trim()}`] : [])),
      );
    expect(offenders).toEqual([]);
  });
});

describe('formatDateTime', () => {
  it('writes a missing or unparsable timestamp as "-", not "Invalid Date" or a thrown RangeError', () => {
    expect(formatDateTime(new Date('not a date'))).toBe('-');
    expect(formatDateTime(Number.NaN, 'date')).toBe('-');
    expect(formatDateTime(new Date(Date.UTC(2026, 11, 5, 12)), 'date', 'en')).toBe('Dec 5, 2026');
    expect(formatDateTime(new Date('not a date'), 'time')).toBe('-');
  });

  it('timestamps go through the shared presets, not an ad-hoc toLocaleString', () => {
    // `new Date(x).toLocaleString(formatLocale())` printed "12/5/2026, 8:20:07 PM" beside pages that wrote
    // "Dec 5, 2026, 8:20:07 PM". Use formatDateTime(date, preset); calls with explicit options are fine.
    const adHoc = /(?:new Date\(.*|\b(?:d|date|\w+(?:Time|Date|At)))\.toLocale(?:Date)?String\(formatLocale\(\)\)/;
    const offenders = Object.entries(sources)
      .filter(([file]) => !file.includes('/demo/'))
      .flatMap(([file, text]) =>
        text.split('\n').flatMap((line, i) => (adHoc.test(line) ? [`${file}:${i + 1}: ${line.trim()}`] : [])),
      );
    expect(offenders).toEqual([]);
  });

  it('times of day go through the time presets too', () => {
    // A bare toLocaleTimeString or the hour/minute pair is formatDateTime(date, 'time' | 'timeShort'), which also
    // writes "-" for a missing timestamp. Options with another meaning (a 24-hour log column) are fine.
    const adHoc = /\.toLocaleTimeString\(formatLocale\(\)(?:\)|, \{ hour: '2-digit', minute: '2-digit'(?:, second: '2-digit')? \}\))/;
    const offenders = Object.entries(sources)
      .filter(([file]) => !file.includes('/demo/'))
      .flatMap(([file, text]) =>
        text.split('\n').flatMap((line, i) => (adHoc.test(line) ? [`${file}:${i + 1}: ${line.trim()}`] : [])),
      );
    expect(offenders).toEqual([]);
  });
});
