// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The smaller pages and components (dashboard, alerts, analytics, AI assistant, agents and the agent panels,
 * marketplace, organizations, the auth pages, storage locations, fabric, the VPN widget, the site selector) colour
 * states with the theme tokens, which carry a per-theme shade. Kept: the marketplace rating stars (a rating, not a
 * state) and the green shell prompt on the downloads page's dark command block.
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
const KEPT = /fill-yellow-400 text-yellow-400|text-green-400">\$<\/span>/;
const ROOTS = [
  'pages/dashboard', 'pages/alerts', 'pages/analytics', 'pages/ai', 'pages/agents', 'pages/marketplace',
  'pages/organizations', 'pages/auth', 'pages/storage-locations', 'pages/fabric',
  'components/agent', 'components/vpn', 'components/layout',
];

describe('smaller pages and components colour states with theme tokens', () => {
  it('no raw palette status colour', () => {
    const offenders = ROOTS.flatMap((r) => files(join(SRC, ...r.split('/')))).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !KEPT.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
