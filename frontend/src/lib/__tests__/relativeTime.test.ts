// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "5m ago" reads in the reader's language, and no code builds the phrase in English again (`${mins}m ago`) or asks
 * date-fns for one with no locale (it wrote "about 2 hours ago" on Spanish and Chinese pages).
 */
import { describe, expect, it } from 'vitest';
import { relativeTime, relativeTimeOrNever } from '../relativeTime';

const sources = import.meta.glob(['/src/**/*.{ts,tsx}', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const NOW = Date.UTC(2026, 11, 5, 12, 0, 0);
const ago = (seconds: number) => new Date(NOW - seconds * 1000).toISOString();

describe('relativeTime', () => {
  it('writes the compact phrase in English as before, and the long one date-fns wrote', () => {
    expect(relativeTime(ago(5 * 60), { now: NOW })).toBe('5m ago');
    expect(relativeTime(ago(3 * 3600), { now: NOW })).toBe('3h ago');
    expect(relativeTime(ago(5 * 60), { now: NOW, style: 'long' })).toBe('5 minutes ago');
    expect(relativeTime(ago(1 * 3600), { now: NOW, style: 'long' })).toBe('1 hour ago');
    expect(relativeTime(ago(20), { now: NOW })).toBe('just now');
    expect(relativeTime(ago(-30), { now: NOW })).toBe('just now'); // clock skew
  });

  // The test i18n setup loads English only, so the language is passed the way formatLocale() would resolve it.
  it("writes it in the app's language", () => {
    expect(relativeTime(ago(5 * 60), { now: NOW, lng: 'es' })).toBe('hace 5 min');
    expect(relativeTime(ago(3 * 86400), { now: NOW, style: 'long', lng: 'es' })).toBe('hace 3 días');
    expect(relativeTime(ago(5 * 60), { now: NOW, lng: 'zh' })).toBe('5分钟前');
  });

  it('gives a date past a week, and null, "Never" or "Unknown" without a readable time', () => {
    expect(relativeTime(ago(10 * 86400), { now: NOW })).toMatch(/2026/);
    expect(relativeTime(ago(10 * 86400), { now: NOW })).not.toMatch(/\d:\d\d/);
    expect(relativeTime(ago(10 * 86400), { now: NOW, timeOfDay: true })).toMatch(/2026.*\d:\d\d/);
    expect(relativeTime(null)).toBeNull();
    expect(relativeTime('not a date')).toBeNull();
    expect(relativeTimeOrNever(null)).toBe('Never');
    expect(relativeTimeOrNever('not a date')).toBe('Unknown');
  });

  it('is the only way code writes one', () => {
    const english = /`\$\{[^}]+\}(?:m|h|d|s) ago`|'(?:Just now|just now)'/;
    const dateFns = /formatDistance(?:ToNow|Strict|ToNowStrict)?\(/;
    const offenders = Object.entries(sources).filter(([file]) => !file.endsWith('/lib/relativeTime.ts')).flatMap(([file, text]) =>
      text.split('\n').flatMap((line, i) => (english.test(line) || dateFns.test(line) ? [`${file}:${i + 1}: ${line.trim()}`] : [])),
    );
    expect(offenders).toEqual([]);
  });
});
