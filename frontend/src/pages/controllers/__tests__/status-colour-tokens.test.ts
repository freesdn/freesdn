// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Controllers (page and components), access points and the hypervisor pages colour states with the theme tokens,
 * which carry a per-theme shade. The access point channel heat map keeps five steps: success, success/60, warning,
 * degraded and destructive, each cell's text in that step's own foreground.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [p] : [];
  });
const RAW = /\b(?:text|bg|border|ring|fill|stroke|shadow)-(?:red|rose|green|emerald|amber|yellow|orange|blue)-\d{2,3}\b/;
const ROOTS = [['pages', 'controllers'], ['components', 'controllers'], ['pages', 'access-points'], ['pages', 'hypervisor']];

describe('controllers, access points and hypervisor colour states with theme tokens', () => {
  it('no raw palette status colour', () => {
    const offenders = ROOTS.flatMap((r) => files(join(SRC, ...r))).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
