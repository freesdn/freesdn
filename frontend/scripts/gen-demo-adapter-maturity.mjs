// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Regenerates src/demo/adapterMaturity.json from the backend's single source of
 * truth, app/adapters/maturity.py, for the demo's GET /adapters/maturity.
 *
 *   node scripts/gen-demo-adapter-maturity.mjs
 *
 * src/demo/__tests__/adapterMaturity.test.ts fails when the JSON drifts from
 * maturity.py; run this after every maturity.py edit.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const LEVEL = { _VERIFIED: 'verified', _EXPERIMENTAL: 'experimental' };
const WRITE = {
  _W_LIVE: 'live_validated',
  _W_PARTIAL: 'partial',
  _W_MOCK: 'mock_tested',
  _W_DISABLED: 'disabled',
  _W_EXPERIMENTAL: 'experimental',
};

/** Adjacent Python string literals, concatenated. */
const pyStrings = (text) =>
  [...text.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(["\\])/g, '$1')).join('');

/** Parse ADAPTER_MATURITY out of maturity.py source text. */
export function parseAdapterMaturity(source) {
  const src = source.replace(/\r\n/g, '\n');
  const start = src.indexOf('ADAPTER_MATURITY: dict[str, MaturityInfo] = {');
  if (start < 0) throw new Error('ADAPTER_MATURITY table not found in maturity.py');
  const out = {};
  const entry = /^ {4}"([a-z_]+)": MaturityInfo\(\n([\s\S]*?)^ {4}\),$/gm;
  entry.lastIndex = start;
  for (let m = entry.exec(src); m; m = entry.exec(src)) {
    const body = m[2]
      .split('\n')
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');
    const level = body.match(/\b(_VERIFIED|_EXPERIMENTAL)\b/)?.[1];
    const write = body.match(/write_maturity=(_W_[A-Z]+)/)?.[1];
    const [positional, writeNote = ''] = body.split(/write_note=/);
    const notesKw = positional.match(/notes=([\s\S]*?)(?:,\s*\n\s*write_maturity=|$)/)?.[1];
    const notesText = notesKw ?? positional.replace(/write_maturity=_W_[A-Z]+,?/, '');
    out[m[1]] = {
      maturity: LEVEL[level] ?? 'experimental',
      notes: pyStrings(notesText),
      write_maturity: WRITE[write] ?? 'mock_tested',
      write_note: pyStrings(writeNote),
    };
  }
  return out;
}

const here = dirname(fileURLToPath(import.meta.url));
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const source = readFileSync(resolve(here, '../../backend/app/adapters/maturity.py'), 'utf8');
  const out = resolve(here, '../src/demo/adapterMaturity.json');
  writeFileSync(out, `${JSON.stringify(parseAdapterMaturity(source), null, 2)}\n`);
  console.log(`wrote ${out}`);
}
