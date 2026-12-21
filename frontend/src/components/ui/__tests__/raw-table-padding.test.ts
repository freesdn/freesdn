// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A hand-built `<table>` whose cells have no horizontal padding runs its columns together: the Proxmox firewall rules
 * read "0in" and "ACCEPT10.10.0.0/16", the SLA report archive put the date against the title. The house pattern is a
 * `pr-3` gutter on every cell but the last (or `[&_td]:px-*` on the table). This ratchet allows at most one cell per
 * table without a gutter: the last column, which needs none.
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

/** A cell has a gutter if it sets one itself, or its class is computed (cannot be read here). */
const hasGutter = (attrs: string) => /\b(p|px|pl|pr)-(\d|\[)/.test(attrs) || /className=\{/.test(attrs);

describe('hand-built tables pad their cells', () => {
  it('every raw <table> leaves at most its last column without a gutter', () => {
    const offenders = files(SRC).flatMap((f) => {
      const src = readFileSync(f, 'utf8');
      const rel = relative(SRC, f).replace(/\\/g, '/');
      return [...src.matchAll(/<table\b[^>]*>/g)].flatMap((m) => {
        if (/\[&_td\]:(p|px)-/.test(m[0])) return [];
        const body = src.slice(m.index, src.indexOf('</table>', m.index));
        const bare = [...body.matchAll(/<td\b([^>]*)>/g)].filter((c) => !hasGutter(c[1])).length;
        return bare > 1 ? [`${rel}:${src.slice(0, m.index).split('\n').length} (${bare} cells)`] : [];
      });
    });
    expect(offenders).toEqual([]);
  });
});
