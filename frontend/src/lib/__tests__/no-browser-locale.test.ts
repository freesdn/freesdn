// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * Dates and numbers are written in the app language (formatLocale()), not the browser's. `[]` or `undefined`
 * as the locale picks the browser's, so an English app in a Spanish browser showed Spanish months. Reading
 * the browser's time zone (`Intl.DateTimeFormat().resolvedOptions()`) is fine.
 */
const SRC = resolve(process.cwd(), 'src');
const BAD = /\.toLocale(?:Date|Time)?String\(\s*(?:\[\]|undefined)\s*[,)]|Intl\.(?:NumberFormat|DateTimeFormat)\(\s*(?:\[\]|undefined)?\s*[,)]/;

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return ['__tests__', 'demo', 'generated'].includes(name) ? [] : files(p);
    return /\.(ts|tsx)$/.test(name) && !/\.test\.|\.stories\./.test(name) ? [p] : [];
  });
}

describe('dates and numbers follow the app language', () => {
  it('no formatter falls back to the browser locale', () => {
    const hits = files(SRC).flatMap((p) =>
      readFileSync(p, 'utf-8')
        .split('\n')
        .map((line, i) => (BAD.test(line) && !line.includes('.resolvedOptions()') ? `${p.slice(SRC.length + 1)}:${i + 1}` : ''))
        .filter(Boolean),
    );
    expect(hits).toEqual([]);
  });
});
