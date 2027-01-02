// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Where a badge is red for the bad state, its good state is green. The WAN health card showed "Online" in the blue of
 * a plain "Enabled", beside a red "Offline": the same word is green on every other page. Blue stays for a badge
 * that only tells on from off, which has no red.
 */
import { globSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = join(__dirname, '..', '..', '..');

describe('a badge with a red state', () => {
  it('shows the good state in green', () => {
    const found: string[] = [];
    for (const file of globSync('pages/**/*.tsx', { cwd: root })) {
      if (file.includes('__tests__')) continue;
      readFileSync(join(root, file), 'utf8').split(/\r?\n/).forEach((line, i) => {
        // A toast has no green variant, and an unknown value (null) is neither good nor bad.
        if (/toast\(/.test(line) || /===? null \? 'default'|=== 0 \? 'default'/.test(line)) return;
        if (/^\s*(<Badge\b.*)?(variant=\{|const (variant|tone) = )[^;]*\? 'default' : [^;]*'destructive'/.test(line)) found.push(`${file}:${i + 1}`);
      });
    }
    expect(found).toEqual([]);
  });
});
