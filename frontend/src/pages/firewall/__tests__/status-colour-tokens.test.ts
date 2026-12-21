// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Gateway and firewall pages colour states with the theme tokens (text-success, bg-warning/10, border-destructive/20,
 * text-info), which carry a per-theme text shade. A raw palette colour (text-amber-500, text-green-600) has one shade
 * for both themes: amber on white fails contrast in light mode. Vendor brand colours are exempt: they name a vendor,
 * not a state. Covers firewall/, gateway/ (orchestration) and every gateway-* page.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const PAGES = join(__dirname, '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) ? [p] : [];
  });
const roots = readdirSync(PAGES).filter((d) => d === 'firewall' || d === 'gateway' || d.startsWith('gateway-')).map((d) => join(PAGES, d));
const RAW = /\b(?:text|bg|border)-(?:red|rose|green|emerald|amber|yellow|orange|blue)-\d{2,3}\b/;
// Vendor brand marks, and the orchestration page's VLAN role palette (a category per role, not a state).
// The role palette pairs a light-mode -700 with the dark -400 (2026-12-07: -400 alone was about 2:1 on white).
const BRAND = /^\s*[a-z_]+: 'bg-[a-z]+-500\/10 text-[a-z]+-700 dark:text-[a-z]+-400',|color: 'text-|^\s*(?:opnsense|pfsense|mikrotik|openwrt):|rounded-full bg-(?:orange|blue|sky|green)-500"/;

describe('gateway pages colour states with theme tokens', () => {
  it('no raw palette status colour outside vendor brand marks', () => {
    const offenders = roots.flatMap(files).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !BRAND.test(line) && !/^\s*(?:\/\/|\*|\/\*\*)/.test(line))
        .map(({ n }) => `${relative(PAGES, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
