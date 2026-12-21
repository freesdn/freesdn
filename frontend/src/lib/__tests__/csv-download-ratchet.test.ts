// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * 18 of 21 CSV exports built their own download without the UTF-8 byte-order mark, so Excel opened them in the
 * local code page: Spanish and Chinese headers and any non-ASCII name came out garbled. Three also escaped cells
 * their own way (negative numbers turned into text, one left its headers unescaped). Every CSV the browser builds
 * goes through `downloadCsv` and `escapeCell` in lib/csv. The audit export saves the file the server wrote.
 */
const SRC = join(__dirname, '..', '..');
const SERVER_FILES = new Set(['pages/security/SecurityPage.tsx']);

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : sourceFiles(p);
    return /\.tsx?$/.test(p) && !/\.(stories|test)\.tsx?$/.test(p) ? [p] : [];
  });
}

describe('CSV exports use lib/csv', () => {
  it('no file outside lib/csv builds a text/csv blob', () => {
    const offenders = sourceFiles(SRC)
      .map((p) => ({ rel: relative(SRC, p).replace(/\\/g, '/'), text: readFileSync(p, 'utf8') }))
      .filter(({ rel }) => rel !== 'lib/csv.ts' && !SERVER_FILES.has(rel))
      .filter(({ text }) => /new Blob\([^)]*text\/csv/s.test(text))
      .map(({ rel }) => rel);
    expect(offenders).toEqual([]);
  });
});
