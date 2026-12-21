// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The enterprise pages (health, alert rules, notification providers, topology) colour states with the theme tokens,
 * which carry a per-theme shade. The health scale keeps four steps: success, warning, degraded (its own token, between
 * warning and destructive) and destructive. Category colours stay: the topology device types and link-speed legend,
 * and the notification channel palette.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const ENTERPRISE = join(__dirname, '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) && !/\.test\.tsx$/.test(e.name) ? [p] : [];
  });
const RAW = /\b(?:text|bg|border|ring|fill|stroke|shadow)-(?:red|rose|green|emerald|amber|yellow|orange|blue)-\d{2,3}\b/;
const CATEGORY = /color: 'text-|^\s*[a-z]+:\s+\{ text: 'text-|rounded bg-emerald-500" \/>/;

describe('enterprise pages colour states with theme tokens', () => {
  it('no raw palette status colour outside the category maps', () => {
    const offenders = files(ENTERPRISE).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(ENTERPRISE, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });

  it('the health gauge names its stroke classes whole', () => {
    const gauge = readFileSync(join(ENTERPRISE, 'health', 'components', 'HealthGauge.tsx'), 'utf8');
    expect(gauge).not.toMatch(/replace\('text-', 'stroke-'\)/);
    for (const c of ['stroke-success', 'stroke-warning', 'stroke-degraded', 'stroke-destructive']) expect(gauge).toContain(c);
  });
});
