// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Percentages reached the UI as raw ratios and were printed whole: a Proxmox node at "41.27272727272727%", wider
 * than its card. Every printed percentage goes through `formatPercent` (the reader's number format, one decimal at
 * most); a missing value reads "-" instead of "null%". The ratchet keeps raw `{x}%` prints out of the UI (CSS widths
 * and positions are not text and stay raw).
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import { formatPercent } from '@/lib/number';

describe('formatPercent', () => {
  it('rounds a raw ratio to one decimal at most', () => {
    expect(formatPercent(41.27272727272727, 1, 'en')).toBe('41.3%');
    expect(formatPercent(41, 1, 'en')).toBe('41%');
    expect(formatPercent(41.27272727272727, 0, 'en')).toBe('41%');
  });

  it('writes the decimal in the reader\'s format', () => {
    expect(formatPercent(87.5, 1, 'es')).toBe('87,5%');
  });

  it('reads a numeric string and turns a missing value into "-"', () => {
    expect(formatPercent('12.04', 1, 'en')).toBe('12%');
    expect(formatPercent(null)).toBe('-');
    expect(formatPercent(undefined)).toBe('-');
    expect(formatPercent('n/a')).toBe('-');
  });
});

const SRC = join(__dirname, '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' || e.name === 'demo' ? [] : files(p);
    return /\.tsx$/.test(e.name) ? [p] : [];
  });
const RAW = /(?<![$\w])\{[a-zA-Z_][\w.!?]*\}%|\$\{[a-zA-Z_][\w.!?]*\}%/;
const NOT_TEXT = /style=|width:|height:|left:|animate=/;

describe('printed percentages', () => {
  it('go through formatPercent', () => {
    const offenders = files(SRC).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !NOT_TEXT.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
