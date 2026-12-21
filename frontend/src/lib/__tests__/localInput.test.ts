// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A datetime-local field holds the reader's local clock. Until 2026-12-08 the camera export window, the NVR playback
 * search and the log explorer filled theirs with `toISOString().slice(0, 16)`, the UTC clock: a reader in New York saw
 * a recording that began at 09:30 as 14:30, and the clip exported was five hours later than the one chosen. Export
 * file names took the UTC date the same way, so a list saved in the evening was named after tomorrow.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { localDate, toLocalInput } from '../localInput';

let tz: string | undefined;
beforeEach(() => {
  tz = process.env.TZ;
  process.env.TZ = 'America/New_York';
});
afterEach(() => {
  if (tz === undefined) delete process.env.TZ;
  else process.env.TZ = tz;
});

it('shows the local clock and reads back as the same instant', () => {
  const iso = '2026-12-08T14:30:00.000Z';
  expect(toLocalInput(iso)).toBe('2026-12-08T09:30');
  expect(new Date(toLocalInput(iso)).toISOString()).toBe(iso);
  expect(toLocalInput(Date.parse(iso))).toBe('2026-12-08T09:30');
  expect(toLocalInput(new Date(iso))).toBe('2026-12-08T09:30');
});

it('gives an empty field for nothing or nonsense', () => {
  expect(toLocalInput('')).toBe('');
  expect(toLocalInput(null)).toBe('');
  expect(toLocalInput(undefined)).toBe('');
  expect(toLocalInput('not a time')).toBe('');
});

it('no page fills a datetime-local field with the UTC clock', () => {
  const SRC = join(__dirname, '..', '..');
  const walk = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) return f === '__tests__' || f === 'node_modules' ? [] : walk(p);
    return /\.tsx?$/.test(f) && f !== 'localInput.ts' ? [p] : [];
  });
  const offenders = walk(SRC).filter((p) => /(toISOString\(\)|\biso)\.slice\(0,\s*16\)/.test(readFileSync(p, 'utf8')));
  expect(offenders).toEqual([]);
});

it("dates an export by the reader's calendar", () => {
  // 22:00 in New York on the 8th is already the 9th in UTC; the file a reader saves that evening is the 8th's.
  expect(localDate(Date.parse('2026-12-09T03:00:00.000Z'))).toBe('2026-12-08');
  const PAGES = join(__dirname, '..', '..', 'pages');
  const walk = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) return f === '__tests__' ? [] : walk(p);
    return /\.tsx?$/.test(f) ? [p] : [];
  });
  expect(walk(PAGES).filter((p) => /new Date\(\)\.toISOString\(\)\.slice\(0,\s*10\)/.test(readFileSync(p, 'utf8')))).toEqual([]);
});
