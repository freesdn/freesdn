// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Discovery pages colour states (live link, created / updated / failed counts, scan results, online agents) with the
 * theme tokens, which carry a per-theme shade. Exempt: the vendor badge colours and the agent scan option icons.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) ? [p] : [];
  });
const RAW = /\b(?:text|bg|border)-(?:red|rose|green|emerald|amber|yellow|orange|blue|purple)-\d{2,3}\b/;
const CATEGORY = /^\s*'?[a-z-]+'?: 'bg-|scan option colour/;

describe('discovery pages colour states with theme tokens', () => {
  it('no raw palette status colour outside the vendor and scan option colours', () => {
    const offenders = files(join(SRC, 'pages', 'discovery')).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
