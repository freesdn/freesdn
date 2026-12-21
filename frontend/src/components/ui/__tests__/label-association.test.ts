// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A label's `htmlFor` names a field in the same file. Ten labels pointed at ids no field had (most on selects, whose
 * trigger had no id): clicking the label focused nothing, and the label was tied to no field. A label for plain
 * text (the profile's email) has no `htmlFor` at all.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) ? [p] : [];
  });

describe('label association ratchet', () => {
  it('every literal htmlFor names a literal id in the same file', () => {
    const broken: string[] = [];
    for (const f of files(SRC)) {
      const s = readFileSync(f, 'utf8');
      const ids = new Set([...s.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
      for (const m of s.matchAll(/htmlFor="([^"]+)"/g)) {
        if (!ids.has(m[1])) broken.push(`${relative(SRC, f)}: htmlFor="${m[1]}"`);
      }
    }
    expect(broken).toEqual([]);
  });
});
