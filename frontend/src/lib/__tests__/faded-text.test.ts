// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Text on the gateway, Hypervisor, Storage, VoIP and camera pages is not faded below 60%. On 2026-12-08 small text
 * at 30 to 50% alpha (a zero count in the bulk-connect results, the import wizard's later steps, the recording
 * timeline's "no recordings", and captions over the black video area at `text-white/40`, about 3.7:1) read below
 * the 4.5:1 that small text needs. Faded icons stay: they are decoration next to text that says the same.
 * A sized-text class (`text-xs`, `text-sm`, `text-[11px]`, ...) in the same class string as a faded text colour
 * marks text, not an icon.
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(
  [
    '/src/pages/hypervisor/**/*.tsx',
    '/src/pages/storage/**/*.tsx',
    '/src/pages/voip/**/*.tsx',
    '/src/pages/cameras/**/*.tsx',
    '/src/components/cameras/**/*.tsx',
    '/src/pages/firewall/**/*.tsx',
    '/src/pages/gateway/**/*.tsx',
    '!**/__tests__/**',
    '!**/*.test.tsx',
    '!**/*[Uu]ni[Ff]i*/**',
    '!**/*[Uu]ni[Ff]i*.tsx',
    '!**/*[Oo]mada*/**',
    '!**/*[Oo]mada*.tsx',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const SIZED_TEXT = /\btext-(?:xs|sm|base|lg|\[\d+px\])\b/;
// A text colour at 10 to 59% alpha, not behind a hover: or similar variant.
const FADED_TEXT = /(?<![:\w-])text-(?:muted-foreground|foreground|white|destructive|warning|success|info)\/[1-5]\d\b/;

describe('faded text', () => {
  it('finds the sources', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(50);
  });

  it('keeps sized text at 60% alpha or more', () => {
    const faded: string[] = [];
    for (const [file, src] of Object.entries(sources)) {
      // Each quoted class string on its own: '...', "..." or `...`.
      for (const m of src.matchAll(/(["'`])([^"'`\n]*)\1/g)) {
        const classes = m[2];
        if (SIZED_TEXT.test(classes) && FADED_TEXT.test(classes)) {
          faded.push(`${file}: ${classes.trim()}`);
        }
      }
    }
    expect(faded).toEqual([]);
  });
});
