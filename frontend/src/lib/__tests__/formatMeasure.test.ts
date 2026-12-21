// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Temperatures, transfer rates and bitrates on this week's pages read in the reader's number format, with a space
 * before the unit. Until 2026-12-08 they printed the raw value glued to it: "47.123456°C", "12500 kbps", a replication
 * rate with every decimal Proxmox sent, and "°C" alone for an NVR disk with no reading.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect, it } from 'vitest';
import { formatMeasure } from '../number';

it('formats the value in the reader\'s language with its unit', () => {
  expect(formatMeasure(47.123456, '°C', 1, 'en')).toBe('47.1 °C');
  expect(formatMeasure(12500, 'kbps', 0, 'en')).toBe('12,500 kbps');
  expect(formatMeasure(87.5, 'MB/s', 1, 'es')).toBe('87,5 MB/s');
  expect(formatMeasure('42', '°C', 0, 'en')).toBe('42 °C');
});

it('a missing or unreadable value is "-", not a bare unit', () => {
  expect(formatMeasure(null, '°C')).toBe('-');
  expect(formatMeasure(undefined, 'kbps')).toBe('-');
  expect(formatMeasure('', 'MB/s')).toBe('-');
  expect(formatMeasure(Number.NaN, '°C')).toBe('-');
});

const SRC = join(__dirname, '..', '..');
const ROOTS = ['pages/gateway', 'pages/firewall/gateway-tabs', 'pages/storage', 'pages/hypervisor', 'pages/voip',
  'pages/cameras', 'components/cameras'].map((d) => join(SRC, d));
const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === '__tests__' ? [] : files(p);
    return /\.tsx?$/.test(p) ? [p] : [];
  });
// A raw value glued to a unit: `${x}°C`, `${x} kbps`, `{x}°C` in JSX.
const RAW = /(?:\$\{[^}]+\}|\{[\w.?]+\})\s?(?:°C|kbps|MB\/s)/;

it('no page on this week\'s list prints a raw value before °C, kbps or MB/s', () => {
  const offenders = ROOTS.flatMap(files).flatMap((p) =>
    readFileSync(p, 'utf8')
      .split('\n')
      .map((line, i) => ({ line, n: i + 1 }))
      .filter(({ line }) => RAW.test(line) && !/^\s*(?:\/\/|\*)/.test(line))
      .map(({ n, line }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n} ${line.trim().slice(0, 80)}`),
  );
  expect(offenders).toEqual([]);
});
