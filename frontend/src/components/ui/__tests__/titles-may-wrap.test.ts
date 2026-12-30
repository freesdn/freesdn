// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob('../{alert,card,dialog,label}.tsx', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

/** A title or a field name often takes two lines in Spanish on a phone. With a line height of 1 they touched. */
describe('titles and labels that take two lines', () => {
  it('reads the four shared components', () => expect(Object.keys(sources)).toHaveLength(4));

  it.each(Object.entries(sources))('%s leaves room between its lines', (_file, source) => {
    expect(source).toContain('leading-tight');
    expect(source).not.toContain('leading-none');
  });
});

const pages = import.meta.glob('../../../{pages,components}/**/*.tsx', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

/** "Editar configuración" stood outside its card on a phone 360 px wide: the row could not wrap. */
describe('a card heading with a button beside it', () => {
  it('lets the button go below the text', () => {
    expect(Object.keys(pages).length).toBeGreaterThan(300);
    const row = /<div className="flex items-center justify-between[^"]*">\s*<div>\s*<CardTitle/;
    expect(Object.keys(pages).filter((file) => row.test(pages[file]))).toEqual([]);
  });
});
