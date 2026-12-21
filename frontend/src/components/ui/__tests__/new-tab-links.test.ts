// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * 15 links opened a new tab without telling a screen reader (and four inline text links showed no sign at all).
 * Every `target="_blank"` link now ends with `<NewTabHint />` ("(opens in a new tab)", en/es/zh), or, when an
 * `aria-label` names it (which hides its content), carries `common:opensInNewTab` in that label.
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

describe('links that open a new tab say so', () => {
  it('every target="_blank" link has a NewTabHint or the hint in its aria-label', () => {
    const offenders = files(SRC).flatMap((p) => {
      const src = readFileSync(p, 'utf8');
      return [...src.matchAll(/target=["{']_blank/g)].flatMap((m) => {
        const start = src.lastIndexOf('<a', m.index);
        const tagEnd = src.indexOf('>', m.index);
        const tag = src.slice(start, tagEnd);
        const body = src.slice(tagEnd, src.indexOf('</a>', m.index));
        // A label whose own text already says "in a new tab" (the AI provider key-page links) needs no hint.
        if (/aria-label=/.test(tag) ? /opensInNewTab|openProviderDocs/.test(tag) : /<NewTabHint\b/.test(body)) return [];
        return [`${relative(SRC, p).replace(/\\/g, '/')}:${src.slice(0, m.index).split('\n').length}`];
      });
    });
    expect(offenders).toEqual([]);
  });
});
