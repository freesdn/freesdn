// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The shared UI components colour states with the theme tokens. Kept on purpose:
 * - the maturity and capability-maturity badges, whose colours belong to the claim they show (not touched by polish);
 * - the vendor tones in type-badge (they name a vendor, not a state);
 * - the bulk actions bar's delete button, drawn on an inverted bar where the theme shades are reversed.
 * Also: every status token that colours text has a per-theme text shade, `degraded` included, so it reads on white.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const UI = join(__dirname, '..');
const KEPT_FILES = new Set(['maturity-badge.tsx', 'capability-maturity-badge.tsx', 'type-badge.tsx', 'bulk-actions-bar.tsx']);
const RAW = /\b(?:text|bg|border|ring|fill|stroke|shadow)-(?:red|rose|green|emerald|amber|yellow|orange|blue)-\d{2,3}\b/;

describe('shared UI components colour states with theme tokens', () => {
  it('no raw palette status colour outside the kept files', () => {
    const offenders = readdirSync(UI)
      .filter((f) => /\.tsx?$/.test(f) && !/\.(test|stories)\.tsx?$/.test(f) && !KEPT_FILES.has(f))
      .flatMap((f) => readFileSync(join(UI, f), 'utf8').split('\n')
        .map((line, i) => ({ line, n: i + 1 }))
        .filter(({ line }) => RAW.test(line) && !/^\s*(?:\/\/|\*|\/\*\*)/.test(line))
        .map(({ n }) => `${f}:${n}`));
    expect(offenders).toEqual([]);
  });

  it('each status text token has a per-theme text shade', () => {
    const css = readFileSync(join(UI, '..', '..', 'index.css'), 'utf8');
    for (const tok of ['success', 'warning', 'info', 'destructive', 'degraded']) {
      expect(css).toContain(`.text-${tok} { color: hsl(var(--${tok}-text)); }`);
      // Light, dark, and .on-dark (black video and terminal surfaces take the dark shade in both themes).
      expect(css.match(new RegExp(`--${tok}-text:`, 'g'))?.length).toBe(3);
    }
  });
});
