// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every password field says how the browser should fill it. Without `autoComplete`, the browser offers the saved
 * FreeSDN sign-in for a device, controller, PBX, Wi-Fi or webhook secret, and one tap puts the operator's own
 * password into a third-party system. Own-account sign-in fields use `current-password`; everything else uses
 * `new-password` (Chromium's password manager ignores `off` on password fields).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = resolve(process.cwd(), 'src');

function tsxFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== '__tests__' && name !== 'node_modules') tsxFiles(p, out);
    } else if (name.endsWith('.tsx') && !name.includes('.stories.') && !name.includes('.test.')) {
      out.push(p);
    }
  }
  return out;
}

/** The text of each `<Input ...>` / `<input ...>` tag, honouring `{...}` expressions that contain `>`. */
function inputTags(source: string): Array<{ text: string; line: number }> {
  const tags: Array<{ text: string; line: number }> = [];
  const re = /<(Input|input)\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(source))) {
    let i = re.lastIndex;
    let depth = 0;
    let quote: string | null = null;
    for (; i < source.length; i++) {
      const c = source[i];
      if (quote) {
        if (c === quote) quote = null;
      } else if (c === '"' || (depth > 0 && (c === "'" || c === '`'))) quote = c;
      else if (c === '{') depth++;
      else if (c === '}') depth--;
      else if (c === '>' && depth === 0) break;
    }
    tags.push({ text: source.slice(m.index, i + 1), line: source.slice(0, m.index).split('\n').length });
  }
  return tags;
}

const PASSWORD_TYPE = /\btype=("password"|\{[^}]*'password'[^}]*\})/;

describe('password fields', () => {
  it('all declare autoComplete, and none relies on "off"', () => {
    const offenders: string[] = [];
    for (const file of tsxFiles(SRC)) {
      for (const tag of inputTags(readFileSync(file, 'utf8'))) {
        if (!PASSWORD_TYPE.test(tag.text)) continue;
        if (!/\bautoComplete=/.test(tag.text) || tag.text.includes('autoComplete="off"')) {
          offenders.push(`${relative(SRC, file)}:${tag.line}`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});
