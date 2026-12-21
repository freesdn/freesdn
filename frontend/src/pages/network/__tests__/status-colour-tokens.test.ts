// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Network pages colour states (online / offline devices, blocked clients, the health grade) with the theme tokens,
 * which carry a per-theme shade. Exempt: the device type colours, the quick-access card colours and the wireless
 * (purple) / wired (blue) client colours.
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
const RAW = /\b(?:text|bg|border)-(?:red|rose|green|emerald|amber|yellow|orange|blue|purple)-\d{2,3}\b/;
const CATEGORY = /connection kind colour|deviceTypes\.|iconColor=|bgColor=/;

describe('network pages colour states with theme tokens', () => {
  it('no raw palette status colour outside the category colours', () => {
    const offenders = files(join(SRC, 'pages', 'network')).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
