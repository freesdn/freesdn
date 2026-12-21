// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * `value.replace('_', ' ')` replaces only the first underscore: a VPN topology read "point to_point" and a
 * multi-word operation or integration type kept the rest of its underscores. Humanise an enum with `humanizeValue`
 * (lib/statusText), or a translation with it as the default, or at least `.replace(/_/g, ' ')`.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [p] : [];
  });

describe('enum values lose every underscore', () => {
  it("no source file humanises with replace('_', ' ')", () => {
    const offenders = files(SRC)
      .filter((p) => /\.replace\(\s*(['"])_\1\s*,/.test(readFileSync(p, 'utf8')))
      .map((p) => relative(SRC, p).replace(/\\/g, '/'));
    expect(offenders).toEqual([]);
  });
});
