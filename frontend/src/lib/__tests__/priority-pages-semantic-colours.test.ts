// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * On the priority pages, a status or severity colour comes from the theme tokens (info, success, warning,
 * destructive), and chart series from chart-1..8. Camera event types, camera access levels, call directions and the
 * phone fleet charts used Tailwind's own blue, red, amber and emerald, which follow neither theme.
 *
 * Grey families are allowed only on the discovery log, a terminal surface (`.on-dark`) that stays black in both
 * themes. Purple, cyan and teal category tints have no token yet and are not covered here.
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(
  [
    '/src/pages/{firewall,storage,hypervisor,voip,cameras}/**/*.{ts,tsx}',
    '/src/components/cameras/**/*.{ts,tsx}',
    '!**/__tests__/**',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const SEMANTIC = /\b(?:bg|text|border|ring|fill|stroke|from|to|via)-(?:red|green|yellow|amber|orange|blue|emerald|rose|sky)-\d{2,3}\b/g;
const GREY = /\b(?:bg|text|border)-(?:gray|slate|zinc|neutral|stone)-\d{2,3}\b/g;
const GREY_ALLOWED = new Set(['/src/pages/voip/DiscoveryPage.tsx']);

describe('priority pages use colour tokens', () => {
  it('scans the pages', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(50);
  });

  it('has no raw status palette classes', () => {
    const hits = Object.entries(sources).flatMap(([f, s]) => (s.match(SEMANTIC) ?? []).map((m) => `${f}: ${m}`));
    expect(hits).toEqual([]);
  });

  it('has no raw greys outside the terminal surface', () => {
    const hits = Object.entries(sources)
      .filter(([f]) => !GREY_ALLOWED.has(f))
      .flatMap(([f, s]) => (s.match(GREY) ?? []).map((m) => `${f}: ${m}`));
    expect(hits).toEqual([]);
  });
});
