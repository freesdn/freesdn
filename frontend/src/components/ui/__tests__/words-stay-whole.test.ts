// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(['/src/**/*.tsx', '!/src/**/__tests__/**', '!/src/**/*.test.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

/**
 * `break-all` ends a line at any letter, also with a space beside it: error texts and lists of addresses were cut
 * inside a word. `wrap-anywhere` breaks at a space, and inside a word only when the word alone does not fit.
 */
describe('long values', () => {
  it('break at a space first', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(300);
    expect(Object.entries(sources).filter(([, code]) => /\bbreak-all\b/.test(code)).map(([file]) => file)).toEqual([]);
  });
});
