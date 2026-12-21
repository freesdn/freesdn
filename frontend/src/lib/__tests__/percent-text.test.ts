// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A percentage shown as text goes through `formatPercent` (lib/number.ts), not a value with "%" glued after it in
 * JSX. Glued, an access point's CPU printed the raw reading ("41.2727272727%"), a Spanish page wrote "45.2%" beside
 * counts reading "45,2", and a missing value read "null%" or "0%" (2026-12-07). Style widths
 * (`width: \`${pct}%\``) are CSS, not text, and stay as they are.
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(['/src/**/*.tsx', '!**/__tests__/**'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

describe('percentages in page text', () => {
  it('go through formatPercent', () => {
    const offenders: string[] = [];
    for (const [path, src] of Object.entries(sources)) {
      src.split('\n').forEach((line, i) => {
        if (line.includes('`') || /\b(width|height):/.test(line)) return;
        if (/(?<!\$)\{[^{}]*\}%/.test(line)) offenders.push(`${path}:${i + 1}`);
      });
    }
    expect(offenders).toEqual([]);
  });
});
