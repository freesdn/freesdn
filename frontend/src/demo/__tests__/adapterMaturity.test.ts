// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo's GET /adapters/maturity is a copy of backend maturity.py. A drift
 * either way is a dishonest demo. On failure: node scripts/gen-demo-adapter-maturity.mjs
 */
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
// @ts-expect-error -- plain .mjs generator, no type declarations
import { parseAdapterMaturity } from '../../../scripts/gen-demo-adapter-maturity.mjs';
import { demoAdapterMaturity } from '../adapterMaturity';

const src = readFileSync(resolve(process.cwd(), '../backend/app/adapters/maturity.py'), 'utf8').replace(/\r\n/g, '\n');
const start = src.indexOf('ADAPTER_MATURITY: dict[str, MaturityInfo] = {');
const table = src.slice(start, src.indexOf('\n}\n', start));
const REGEN = 'demo copy is stale: run `node scripts/gen-demo-adapter-maturity.mjs` in frontend/';

describe('demo adapter maturity mirrors backend maturity.py', () => {
  it('the committed copy equals a fresh parse of maturity.py', () => {
    expect(demoAdapterMaturity, REGEN).toEqual(parseAdapterMaturity(src));
  });

  it('the parser reads every entry and its read / write level', () => {
    const ids = [...table.matchAll(/^ {4}"([a-z_]+)": MaturityInfo\(/gm)].map((m) => m[1]);
    expect(ids.length).toBeGreaterThan(10);
    expect(Object.keys(demoAdapterMaturity).sort()).toEqual([...ids].sort());
    const W: Record<string, string> = { LIVE: 'live_validated', PARTIAL: 'partial', MOCK: 'mock_tested', DISABLED: 'disabled', EXPERIMENTAL: 'experimental' };
    for (const [id, info] of Object.entries(demoAdapterMaturity)) {
      const body = table.slice(table.indexOf(`    "${id}": MaturityInfo(`)).split(/\n {4}\),\n/)[0];
      expect(info.maturity, id).toBe(body.match(/\b_(VERIFIED|EXPERIMENTAL)\b/)?.[1]?.toLowerCase());
      expect(info.write_maturity, id).toBe(W[body.match(/write_maturity=_W_([A-Z]+)/)?.[1] ?? 'MOCK']);
      expect(info.notes, id).not.toMatch(/write_maturity|_W_|MaturityInfo|_VERIFIED|_EXPERIMENTAL/);
      if (/write_note=/.test(body)) expect(info.write_note, id).not.toBe('');
    }
  });

  it('every entry is a shipped adapter package', () => {
    const pkgs = readdirSync(resolve(process.cwd(), '../backend/app/adapters'), { withFileTypes: true })
      .filter((d) => d.isDirectory() && !d.name.startsWith('_'))
      .map((d) => d.name);
    for (const id of Object.keys(demoAdapterMaturity)) expect(pkgs, id).toContain(id);
  });
});
