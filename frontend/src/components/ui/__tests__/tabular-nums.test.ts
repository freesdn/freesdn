// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Numbers in 94 hand-built table cells and 163 large stat values on 51 pages used proportional digits, so a column
 * of counts did not line up and a value that updates shifted its neighbours. A base rule in index.css gives every
 * table and every large bold value equal-width digits; this keeps the rule in place.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const css = readFileSync(join(__dirname, '..', '..', '..', 'index.css'), 'utf8').replace(/\r\n/g, '\n');

describe('tabular digits', () => {
  it('tables and large bold values use tabular-nums', () => {
    const rule = /:where\(table\),\n\s*:where\(([^)]*)\):where\(\.font-bold, \.font-semibold\) \{\n\s*font-variant-numeric: tabular-nums;/.exec(css);
    expect(rule).not.toBeNull();
    for (const size of ['.text-xl', '.text-2xl', '.text-3xl', '.text-4xl']) expect(rule?.[1]).toContain(size);
  });
});

describe('table headings', () => {
  // Chinese breaks after any character: "下一地址池" stood on five lines in a narrow table.
  it('are kept in one piece', () => {
    expect(css).toMatch(/\n {2}th \{\n {4}word-break: keep-all;\n {2}\}/);
  });
});

describe('icons', () => {
  // In a narrow row a long text squeezed the icon beside it, on the dashboard to a width of 0.
  it('keep their size', () => {
    expect(css).toMatch(/\n {2}svg\.lucide \{\n {4}flex-shrink: 0;\n {2}\}/);
  });
});
