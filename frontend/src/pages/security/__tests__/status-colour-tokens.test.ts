// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Security, firmware, backups and integrations colour states with the theme tokens, which carry a per-theme shade.
 * Security severity and risk keep their high step apart from medium through the `degraded` token. The integration
 * vendor marks (n8n, Teams, PagerDuty, Jira, ServiceNow) stay: they name a vendor, not a state.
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
const BRAND = /^\s*[a-z0-9]+: 'text-[a-z]+-\d+ bg-[a-z]+-\d+\/10',/;
const ROOTS = ['security', 'firmware', 'backups', 'integrations'];

describe('security, firmware, backups and integrations colour states with theme tokens', () => {
  it('no raw palette status colour outside vendor marks', () => {
    const offenders = ROOTS.flatMap((r) => files(join(SRC, 'pages', r))).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !BRAND.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
