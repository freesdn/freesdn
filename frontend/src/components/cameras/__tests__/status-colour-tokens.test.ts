// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The camera components colour states (online / offline, test results, errors, warnings, the wall's live, REC and
 * reconnecting overlays, bandwidth and slot counters) with the theme tokens, which carry a per-theme shade. Category
 * colours stay: one per recording type (continuous, motion, alarm) in the schedule panels and the timeline with its
 * legend, and one per access level in the camera access panel.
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
const CATEGORY = /labelKey: "|labelKey: 'levels\.|legend\.|-500\/70'/;

describe('camera components colour states with theme tokens', () => {
  it('no raw palette status colour', () => {
    const offenders = files(join(SRC, 'components', 'cameras')).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
