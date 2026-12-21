// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every "x ago" on this week's pages comes from `lib/relativeTime`: it reads in the reader's language, says "Unknown"
 * for a time it cannot read and shows the date after a week. Until 2026-12-08 the gateway, NVR detail and Storage
 * pages kept their own helpers: "5m ago" in every language, "NaNd ago" for an unreadable time and "400d ago" for an
 * old one. A page may keep a thin wrapper, as long as it calls the shared helper.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');
const ROOTS = ['pages/gateway', 'pages/firewall', 'pages/storage', 'pages/hypervisor', 'pages/voip', 'pages/cameras',
  'components/cameras'].map((d) => join(SRC, d));
const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === '__tests__' ? [] : files(p);
    return /\.tsx?$/.test(p) ? [p] : [];
  });

// A helper named like timeAgo, and the text up to the next blank line (its body).
const HELPER = /(?:function\s+(\w*[tT]imeAgo\w*)\s*\(|const\s+(\w*[tT]imeAgo\w*)\s*=\s*\()[\s\S]*?(?:\n\s*\n|$)/g;

it('a time-ago helper on these pages calls the shared one', () => {
  const offenders: string[] = [];
  for (const p of ROOTS.flatMap(files)) {
    const src = readFileSync(p, 'utf8');
    for (const m of src.matchAll(HELPER)) {
      if (!/\brelativeTime(?:OrNever)?\(/.test(m[0])) {
        offenders.push(`${relative(SRC, p).replace(/\\/g, '/')}: ${m[1] ?? m[2]}`);
      }
    }
  }
  expect(offenders).toEqual([]);
});
