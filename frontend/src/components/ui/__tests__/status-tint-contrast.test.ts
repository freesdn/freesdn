// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A status label in its own colour on a tint of that colour reads at 4.5:1 only on the /10 tint: on /20 or /30 the
 * light theme's red, amber and green text fell to about 4.2:1 (an Edge contrast sweep of every page: the logs'
 * "Critical", the security audit's severities and outcomes, voicemail "Urgent"). White text on a translucent fill
 * (the firewall's "High" on bg-destructive/80) read 3.7:1. Hover states are transient and not checked.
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
const TONES = 'destructive|success|warning|info|degraded';
// One class string: the tone's text on a /20 or /30 tint of the same tone (not a hover: state).
const STRONG_TINT = new RegExp(`(?<![:\\w-])bg-(${TONES})/(?:20|30)\\b[^'"\`]*\\btext-\\1\\b|\\btext-(${TONES})\\b[^'"\`]*(?<![:\\w-])bg-\\2/(?:20|30)\\b`);
// White or -foreground text on a 50-80% fill of a status colour.
const TRANSLUCENT_FILL = new RegExp(`(?<![:\\w-])bg-(?:${TONES})/[5-8]0\\b[^'"\`]*\\btext-(?:white|[a-z]+-foreground)\\b`);

describe('status labels on a status tint', () => {
  it('use the /10 tint and solid fills', () => {
    const offenders = files(SRC).flatMap((p) =>
      readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => STRONG_TINT.test(line) || (TRANSLUCENT_FILL.test(line) && !/on-dark|video|absolute/.test(line)))
        .map(({ n }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n}`));
    expect(offenders).toEqual([]);
  });
});
