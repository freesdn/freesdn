// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Settings, the sign-in pages and the gateway components colour states (test results, saved notes, usage bars,
 * dependency dots, warning and info banners) with the theme tokens, which carry a per-theme shade. A raw palette
 * colour has one shade for both themes. The module category palette (core, security, communication) stays: it names
 * a kind of module, not a state.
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
const RAW = /\b(?:text|bg|border|ring|fill|stroke)-(?:red|rose|green|emerald|amber|yellow|orange|blue)-\d{2,3}\b/;
const CATEGORY = /^\s*[a-z_]+: 'bg-[a-z]+-500\/10 text-[a-z]+-600 border-[a-z]+-500\/20',/;
const ROOTS = [['pages', 'settings'], ['components', 'auth'], ['components', 'gateways']];

describe('settings, auth and gateway components colour states with theme tokens', () => {
  it('no raw palette status colour', () => {
    const offenders = ROOTS.flatMap((r) => files(join(SRC, ...r))).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
