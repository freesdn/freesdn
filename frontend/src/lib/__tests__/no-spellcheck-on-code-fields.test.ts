// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * A monospace text area holds code, keys, configs, JSON or address lists. The browser's spell checker
 * underlines every line of it red, and enhanced spell checking can send the text to an online service,
 * which a private key or VPN config must never reach. Such a field sets `spellCheck={false}`.
 */
const SRC = resolve(process.cwd(), 'src');

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return ['__tests__', 'demo', 'generated'].includes(name) ? [] : files(p);
    return /\.tsx$/.test(name) && !/\.test\.|\.stories\./.test(name) ? [p] : [];
  });
}

/** The opening tag starting at `from`, skipping `>` inside `{...}` expressions. */
function openingTag(text: string, from: number): string {
  let depth = 0;
  for (let i = from; i < text.length; i += 1) {
    const c = text[i];
    if (c === '{') depth += 1;
    else if (c === '}') depth -= 1;
    else if (c === '>' && depth === 0) return text.slice(from, i);
  }
  return text.slice(from);
}

describe('code fields are not spell-checked', () => {
  it('every monospace text area sets spellCheck={false}', () => {
    const hits: string[] = [];
    for (const p of files(SRC)) {
      const text = readFileSync(p, 'utf-8');
      for (const m of text.matchAll(/<(?:Textarea|textarea)\b/g)) {
        const tag = openingTag(text, m.index ?? 0);
        if (tag.includes('font-mono') && !tag.includes('spellCheck={false}')) {
          hits.push(`${p.slice(SRC.length + 1).replace(/\\/g, '/')}:${text.slice(0, m.index).split('\n').length}`);
        }
      }
    }
    expect(hits).toEqual([]);
  });
});
