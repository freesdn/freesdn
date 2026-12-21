// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Switch pages colour states (ports up / down, warnings, log levels, config diff lines, temperature, Wi-Fi signal)
 * with the theme tokens, which carry a per-theme shade. Exempt: the link speed colours (10/100M orange, 1G green,
 * 2.5G blue, 10G purple, SFP+), the PoE amber, the received (blue) and sent (emerald) series, and wired / wireless.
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
const RAW = /\b(?:text|bg|border|fill)-(?:red|rose|green|emerald|amber|yellow|orange|blue|purple)-\d{2,3}\b/;
const CATEGORY = /PoE colour|series|'(?:10G|2\.5G|1G|10\/100M)':|link_speed|legend\.speed|SFP+|isWireless|<(?:Wifi|Monitor) className|poe_status === 'delivering'|poe_class|label: '10\/100 Mbps'/;

describe('switch pages colour states with theme tokens', () => {
  it('no raw palette status colour outside the speed, PoE, series and connection colours', () => {
    const offenders = files(join(SRC, 'pages', 'switches')).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !CATEGORY.test(line))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
