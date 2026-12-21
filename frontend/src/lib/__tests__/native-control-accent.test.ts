// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * A ticked native checkbox (44 forms still use one) took the browser's own blue, pale in the dark theme, beside
 * the shared Checkbox in the theme's primary. The base layer gives native controls the primary as accent colour.
 */
describe('native control accent', () => {
  it('native checkboxes take the theme primary', () => {
    const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf-8');
    expect(css).toMatch(/input\[type='checkbox'\][^{]*\{\s*accent-color:\s*hsl\(var\(--primary\)\);/);
  });
});
