// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A `t('key', { defaultValue: '…' })` whose key is in no locale shows its English default in every language, and the
 * parity check cannot see it (it compares the locale files, not the calls). Until 2026-12-08 three did: the gateway
 * backups "Export configuration" button and the automation trigger's "Advanced" group and "* (every event…)" option.
 * Every literal key given a default must be in en, es and zh (a plural key as its `_one` / `_other` forms).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');
const LOCALES = join(SRC, '..', 'public', 'locales');

function flat(node: unknown, prefix: string, out: Set<string>) {
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object') flat(v, key, out);
    else out.add(key.replace(/_(zero|one|two|few|many|other)$/, ''));
  }
}

function keysOf(lang: string): Set<string> {
  const out = new Set<string>();
  for (const file of readdirSync(join(LOCALES, lang)).filter((f) => f.endsWith('.json'))) {
    const ns = file.replace(/\.json$/, '');
    const one = new Set<string>();
    flat(JSON.parse(readFileSync(join(LOCALES, lang, file), 'utf-8')), '', one);
    for (const k of one) {
      out.add(k);
      out.add(`${ns}:${k}`);
    }
  }
  return out;
}

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === '__tests__' || name === 'generated' ? [] : sources(path);
    return /\.tsx?$/.test(name) && !/\.(test|stories)\.tsx?$/.test(name) ? [path] : [];
  });
}

it('every key given a default value is in en, es and zh', () => {
  const langs = ['en', 'es', 'zh'].map((lang) => [lang, keysOf(lang)] as const);
  const call = /\bt\(\s*'([^'$]+)'\s*,\s*\{[^}]*defaultValue/g;
  const missing: string[] = [];
  for (const file of sources(SRC)) {
    const text = readFileSync(file, 'utf-8');
    for (const m of text.matchAll(call)) {
      for (const [lang, keys] of langs) {
        if (!keys.has(m[1])) missing.push(`${relative(SRC, file)}: ${m[1]} (${lang})`);
      }
    }
  }
  expect(missing).toEqual([]);
});
