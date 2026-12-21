// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Headings skipped levels on 22 pages: a section `<h4>` under a card title (`CardTitle`, `DialogTitle` and
 * `SheetTitle` are `<h2>`), or a tab's `<h3>` straight under the page's `<h1>`, so a screen reader's heading list
 * jumped from 1 to 3 or 4. The crawl now finds none. This ratchet keeps the commonest cause out: a file that uses
 * `<h4>` must also have an `<h3>` for it to sit under.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..', '..');

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) && !/\.(test|stories)\.tsx$/.test(e.name) ? [p] : [];
  });

describe('heading levels', () => {
  it('no file uses <h4> without an <h3> above it', () => {
    const offenders = files(SRC)
      .filter((p) => {
        const src = readFileSync(p, 'utf8');
        return /<h4[\s>]/.test(src) && !/<h3[\s>]/.test(src);
      })
      .map((p) => relative(SRC, p).replace(/\\/g, '/'));
    expect(offenders).toEqual([]);
  });
});
