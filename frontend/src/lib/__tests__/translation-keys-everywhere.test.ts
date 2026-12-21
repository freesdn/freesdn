// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { readdirSync, readFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * A literal key that no locale holds is printed as the key itself: the organization page's Save button read
 * "common.save" and three Proxmox dialogs "actions.cancel". This resolves every literal `t('...')` call in the
 * app against the English locale of the namespace that translator was created with (`useTranslation('x')`, an
 * `ns:` prefix or an `{ ns: 'x' }` option). Calls with a `defaultValue` or `returnObjects` are skipped.
 * pages/__tests__/translationKeys.test.ts checks a few pages in all three languages.
 */
const LOCALES = resolve(process.cwd(), 'public/locales/en');
const PLURAL = /_(?:zero|one|two|few|many|other)$/;

const keysByNs: Record<string, Set<string>> = {};
for (const name of readdirSync(LOCALES).filter((n) => n.endsWith('.json'))) {
  const keys = new Set<string>();
  const walk = (node: unknown, path: string) => {
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) walk(v, path ? `${path}.${k}` : k);
    } else {
      keys.add(path);
      keys.add(path.replace(PLURAL, ''));
    }
  };
  walk(JSON.parse(readFileSync(resolve(LOCALES, name), 'utf8')), '');
  keysByNs[basename(name, '.json')] = keys;
}

const sources = import.meta.glob(
  ['/src/**/*.{ts,tsx}', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*', '!/src/demo/**'],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const DECL = /const \{\s*t(?:\s*:\s*(\w+))?\s*(?:,[^}]*)?\}\s*=\s*useTranslation\(\s*(?:'(\w+)'|\[\s*'(\w+)'[^\]]*\])?/g;
const CALL = /(?<![\w.])(\w+)\(\s*'([\w.:-]+)'\s*([,)])/g;

describe('translation keys', () => {
  it('every literal key exists in English', () => {
    const missing: string[] = [];
    for (const [file, text] of Object.entries(sources)) {
      const decls = [...text.matchAll(DECL)].map((m) => ({ at: m.index ?? 0, fn: m[1] ?? 't', ns: m[2] ?? m[3] ?? 'common' }));
      if (!decls.length) continue;
      for (const m of text.matchAll(CALL)) {
        const [, fn, key, end] = m;
        const at = m.index ?? 0;
        const decl = decls.filter((d) => d.fn === fn && d.at < at).pop();
        if (!decl) continue;
        const after = text.slice(at + m[0].length, at + m[0].length + 150);
        if (end === ',' && /defaultValue|returnObjects/.test(after.split(')')[0] + after)) continue;
        let ns = decl.ns;
        let k = key;
        if (key.includes(':')) [ns, k] = key.split(/:(.*)/s);
        else if (end === ',') ns = /^[^)]*?\bns:\s*'(\w+)'/.exec(after)?.[1] ?? ns;
        if (keysByNs[ns] && !keysByNs[ns].has(k)) missing.push(`${file}: ${fn}('${key}') -> ${ns}:${k}`);
      }
    }
    expect(missing).toEqual([]);
  });
});
