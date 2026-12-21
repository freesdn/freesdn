// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Neutral surfaces, borders and text come from the theme tokens (background, card, muted, border, foreground,
 * muted-foreground), never Tailwind's gray / zinc / slate / neutral / stone shades. The SSO buttons on the login page
 * were white and gray in a card of another colour, the recording timeline drew muted-foreground labels on a fixed
 * near-black strip (unreadable in light mode), and a kiosk gauge track was dark gray on a light card.
 *
 * Exempt: terminal blocks marked `on-dark` (dark in both themes on purpose) and the theme picker's swatch.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' || e.name === 'demo' ? [] : files(p);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [p] : [];
  });
const RAW =
  /\b(?:text|bg|border|ring|fill|stroke|from|to|via|divide|outline|placeholder)-(?:gray|zinc|slate|neutral|stone)-\d{2,3}\b/;
const ON_DARK_FILES = new Set(['pages/voip/DiscoveryPage.tsx', 'pages/agents/DownloadsPage.tsx']);
const SWATCH = /swatch: 'bg-/;

describe('neutral colours come from the theme tokens', () => {
  it('no raw gray, zinc, slate, neutral or stone shade', () => {
    const offenders = files(SRC).flatMap((p) => {
      const rel = relative(SRC, p).replace(/\\/g, '/');
      if (ON_DARK_FILES.has(rel)) return [];
      return readFileSync(p, 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !SWATCH.test(line))
        .map(({ n }) => `${rel}:${n}`);
    });
    expect(offenders).toEqual([]);
  });

  it('the exempt terminal blocks are still marked on-dark', () => {
    for (const rel of ON_DARK_FILES) {
      const src = readFileSync(join(SRC, rel), 'utf8');
      const rawLines = src.split('\n').filter((l) => RAW.test(l));
      expect(rawLines.length).toBeGreaterThan(0);
      expect(src).toContain('on-dark bg-zinc-950');
    }
  });
});
