// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Site pages colour states with the theme tokens (text-success, bg-warning/10, border-destructive/20, text-info), which
 * carry a per-theme text shade; a raw palette colour has one shade for both themes. Exempt: the VPN type colours (as
 * on the VPN page) and the primary configuration's star, each marked where it is used.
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
const roots = [join(SRC, 'pages', 'sites')];
const RAW = /\b(?:text|bg|border)-(?:red|rose|green|emerald|amber|yellow|blue)-\d{2,3}\b/;
const CATEGORY = /VPN type colour|the primary marker/;

describe('site pages colour states with theme tokens', () => {
  it('no raw palette status colour outside marked categories', () => {
    const offenders = roots.flatMap(files).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
