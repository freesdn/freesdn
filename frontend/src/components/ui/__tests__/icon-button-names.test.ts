// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An icon-only button needs a name a screen reader announces. 43 had only a `title` (not reliably read, never shown
 * on touch), and the controller's "open web interface" link and the camera stream key's show/hide toggle had no
 * name at all. Every `size="icon"` Button now carries an `aria-label`; this ratchet keeps it that way.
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

/** The end of the JSX opening tag that starts at `i`, skipping `>` inside `{...}` and strings. */
function tagEnd(src: string, i: number): number {
  let depth = 0;
  let quote: string | null = null;
  for (let j = i + 1; j < src.length; j++) {
    const c = src[j];
    if (quote) {
      if (c === quote && src[j - 1] !== '\\') quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') quote = c;
    else if (c === '{') depth++;
    else if (c === '}') depth--;
    else if (c === '>' && depth === 0) return j;
  }
  return -1;
}

describe('icon buttons have a name', () => {
  it('every size="icon" Button has an aria-label', () => {
    const offenders = files(SRC).flatMap((p) => {
      const src = readFileSync(p, 'utf8');
      return [...src.matchAll(/<Button\b/g)].flatMap((m) => {
        const end = tagEnd(src, m.index);
        const tag = src.slice(m.index, end + 1);
        if (!/size=["{']?icon/.test(tag)) return [];
        if (/aria-label(ledby)?=|\{\.\.\./.test(tag)) return [];
        // asChild: the label sits on the child element.
        if (/\basChild\b/.test(tag) && /aria-label=/.test(src.slice(end, src.indexOf('</Button>', end)))) return [];
        return [`${relative(SRC, p).replace(/\\/g, '/')}:${src.slice(0, m.index).split('\n').length}`];
      });
    });
    expect(offenders).toEqual([]);
  });
});
