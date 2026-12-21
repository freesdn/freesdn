// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * A mutation with its own `onError` opts out of the global error toast (queryClient's MutationCache). An
 * `onError` that only writes to the console therefore hides the failure: the phone onboard, decommission,
 * maintenance and provision actions said nothing when they failed. Show it (toast, inline error) instead.
 */
const SRC = resolve(process.cwd(), 'src');
const CONSOLE_ONLY = /onError:\s*(?:async\s*)?\(?[^)=]*\)?\s*=>\s*(?:\{\s*console\.\w+\([^;]*\);?\s*\}|console\.\w+\()/g;

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return ['__tests__', 'demo', 'generated'].includes(name) ? [] : files(p);
    return /\.(ts|tsx)$/.test(name) && !/\.test\.|\.stories\./.test(name) ? [p] : [];
  });
}

describe('mutation failures reach the user', () => {
  it('no onError only logs to the console', () => {
    const hits: string[] = [];
    for (const p of files(SRC)) {
      const text = readFileSync(p, 'utf-8');
      for (const m of text.matchAll(CONSOLE_ONLY)) {
        hits.push(`${p.slice(SRC.length + 1).replace(/\\/g, '/')}:${text.slice(0, m.index).split('\n').length}`);
      }
    }
    expect(hits).toEqual([]);
  });
});
