// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Feature namespaces load lazily, when a component asks for them in useTranslation. A component that reads
 * t('users:...') while asking only for common shows the English default wherever users is not loaded yet: the
 * profile card named roles in English on Settings > Security in Spanish and Chinese (locale pass of 2026-12-19).
 * Every namespace a file reads with an `ns:` prefix must be one its useTranslation loads (common and errors are
 * preloaded at startup). A file that takes `t` from its caller is not checked: the caller's list applies.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');
const PRELOADED = new Set(['common', 'errors']);

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === '__tests__' || name === 'generated' ? [] : files(p);
    return /\.tsx?$/.test(name) && !/\.test\./.test(name) ? [p] : [];
  });
}

it('every ns: prefix a component reads is a namespace it loads', () => {
  const missing: string[] = [];
  for (const file of files(SRC)) {
    const text = readFileSync(file, 'utf8');
    const uses = [...text.matchAll(/useTranslation\(\s*(\[[^\]]*\]|'[^']*'|"[^"]*")?/g)];
    if (!uses.length) continue;
    const loaded = new Set<string>();
    for (const [, arg] of uses) {
      if (!arg) loaded.add('common');
      else for (const [, ns] of arg.matchAll(/['"]([\w-]+)['"]/g)) loaded.add(ns);
    }
    for (const [, ns] of text.matchAll(/\bt\(\s*[`'"]([\w-]+):/g)) {
      if (!loaded.has(ns) && !PRELOADED.has(ns)) missing.push(`${relative(SRC, file)}: ${ns}`);
    }
  }
  expect([...new Set(missing)]).toEqual([]);
});
