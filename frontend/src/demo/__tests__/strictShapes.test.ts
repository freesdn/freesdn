// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The demo's strict-shape switch keeps declared fields only (src/demo/strictShapes.ts). */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';
import { prune, strictShape } from '../strictShapes';

const spec = JSON.parse(readFileSync(join(__dirname, '../../../openapi.json'), 'utf8'));

it('drops fields the reply schema does not declare, at every depth', () => {
  const schema = spec.paths['/api/v1/access-points/'].get.responses['200'].content['application/json'].schema;
  const out = prune(schema, { items: [{ id: 'a', name: 'AP', hostname: 'only-in-demo' }], total: 1, extra: 1 }, spec) as {
    items: Record<string, unknown>[];
  };
  expect(out.items[0]).toMatchObject({ id: 'a', name: 'AP' });
  expect(out.items[0]).not.toHaveProperty('hostname');
  expect(out).not.toHaveProperty('extra');
});

afterEach(() => {
  delete (window as { __demoStrict?: boolean }).__demoStrict;
  vi.unstubAllGlobals();
});

it('is off unless the sweep switches it on', async () => {
  const fetchSpy = vi.fn();
  vi.stubGlobal('fetch', fetchSpy);
  const data = { items: [{ hostname: 'x' }] };
  expect(await strictShape('/access-points', data)).toBe(data);
  expect(fetchSpy).not.toHaveBeenCalled();
});

it('matches a concrete path to its template when switched on', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => spec })));
  (window as { __demoStrict?: boolean }).__demoStrict = true;
  const out = (await strictShape('/access-points/ap-1', { id: 'ap-1', name: 'AP', hostname: 'x' })) as Record<string, unknown>;
  expect(out).not.toHaveProperty('hostname');
  expect(out.name).toBe('AP');
});
