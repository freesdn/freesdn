// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The setup wizard colours states (checks passed, password strength, connection tests, the in-progress and warning
 * notes, the finished screen) with the theme tokens, which carry a per-theme shade; the first screen an operator
 * sees ran on raw green, yellow, red and blue.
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
const RAW = /\b(?:text|bg|border)-(?:red|rose|green|emerald|amber|yellow|orange|blue)-\d{2,3}\b/;

describe('setup wizard colour states with theme tokens', () => {
  it('no raw palette status colour', () => {
    const offenders = files(join(SRC, 'pages', 'setup')).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
