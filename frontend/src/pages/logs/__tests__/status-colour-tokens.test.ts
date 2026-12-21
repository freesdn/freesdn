// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Log pages colour levels, severities, health figures and the activity chart with the theme tokens (destructive,
 * warning, success, info), which carry a per-theme shade. Exempt: the colour per log source (API, auth, device...).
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
const CATEGORY = /labelKey: 'sources\./;

describe('log pages colour states with theme tokens', () => {
  it('no raw palette status colour outside the log source colours', () => {
    const offenders = files(join(SRC, 'pages', 'logs')).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
