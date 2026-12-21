// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A category colour (camera event type, camera access level, phone lifecycle and call status, call direction,
 * gateway device role) on this week's pages reads in both themes: a raw palette text shade pairs the light-mode -700
 * with the dark -400, as the gateway purpose badges do. Until 2026-12-08 these badges used one -500 shade, about 2:1
 * on the light card for amber, cyan, teal and emerald (AA asks 4.5:1 for small text). Icons are exempt (3:1 suffices
 * and -500 meets it), as are the `dark:` halves of a pair.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');
const ROOTS = ['pages/cameras', 'pages/voip', 'components/cameras', 'pages/gateway'].map((d) => join(SRC, d));
const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === '__tests__' ? [] : files(p);
    return p.endsWith('.tsx') ? [p] : [];
  });

// A light-mode text shade lighter than -700, not the dark: half of a pair.
const LIGHT_TEXT = /(?<![\w:-])text-(?:purple|violet|cyan|amber|green|sky|yellow|lime|teal|emerald|orange|pink|fuchsia|blue|indigo|rose|red)-(?:300|400|500|600)\b/;
// An icon: a component tag sized with h-N.
const ICON = /<[A-Z]\w*\s+className="h-\d/;

it('category text in a raw palette colour has a light-mode shade that reads', () => {
  const offenders = ROOTS.flatMap(files).flatMap((p) =>
    readFileSync(p, 'utf8')
      .split('\n')
      .map((line, i) => ({ line, n: i + 1 }))
      .filter(({ line }) => LIGHT_TEXT.test(line) && !ICON.test(line) && !/^\s*(?:\/\/|\*|\/\*\*)/.test(line))
      .map(({ n, line }) => `${relative(SRC, p).replace(/\\/g, '/')}:${n} ${line.trim().slice(0, 80)}`),
  );
  expect(offenders).toEqual([]);
});
