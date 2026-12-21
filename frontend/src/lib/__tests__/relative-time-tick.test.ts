// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * Relative times stood still on a page left open ("just now" an hour later). Every component file that writes one
 * subscribes to `useMinuteTick`. Helper modules that only build the phrase for others are listed here.
 */
const SRC = join(__dirname, '..', '..');
const HELPER_MODULES = new Set(['pages/voip/components.tsx']);
const CALL = /(?<!function\s)(?<![\w.])(relativeTime|relativeTimeOrNever|formatRelativeTime|formatTimeAgo|fmtTimeAgo|timeAgo|relativeTimeLabel)\(/;

function tsxFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' || e.name === 'demo' ? [] : tsxFiles(p);
    return p.endsWith('.tsx') && !/\.(stories|test)\.tsx$/.test(p) ? [p] : [];
  });
}

describe('relative times keep up with the clock', () => {
  it('every component file writing a relative time uses useMinuteTick', () => {
    const missing = tsxFiles(SRC)
      .map((p) => ({ rel: relative(SRC, p).replace(/\\/g, '/'), text: readFileSync(p, 'utf8') }))
      .filter(({ rel }) => !HELPER_MODULES.has(rel))
      .filter(({ text }) => text.split('\n').some((line) => CALL.test(line) && !/^\s*(\/\/|\*|import)/.test(line)))
      .filter(({ text }) => !text.includes('useMinuteTick()'))
      .map(({ rel }) => rel);
    expect(missing).toEqual([]);
  });
});
