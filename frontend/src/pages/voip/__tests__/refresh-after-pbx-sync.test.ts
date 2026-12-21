// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A finished PBX sync refreshed `voip-extensions` and `voip-trunks`, keys no query reads, so the Extensions and VoIP
 * pages kept the pre-sync lists. The sync handler now refreshes a list of keys, and every key on it is one a query
 * really reads.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { QueryClient } from '@tanstack/react-query';
import { expect, it } from 'vitest';
import { PBX_SYNC_QUERY_KEYS, refreshAfterPbxSync } from '../refreshAfterPbxSync';

const SRC = join(__dirname, '..', '..', '..');

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === '__tests__' ? [] : sources(path);
    return /\.tsx?$/.test(name) && !name.includes('.test.') ? [path] : [];
  });
}

it('refreshes the lists the VoIP pages read after a sync', async () => {
  const client = new QueryClient();
  for (const key of [['voip-all-extensions', ['p1'], { siteId: null }], ['voip-all-trunks', ['p1'], { siteId: null }], ['pbx-queues', 'p1']]) {
    client.setQueryData(key, []);
  }
  await refreshAfterPbxSync(client);
  for (const key of ['voip-all-extensions', 'voip-all-trunks', 'pbx-queues']) {
    const [query] = client.getQueryCache().findAll({ queryKey: [key] });
    expect(query?.state.isInvalidated, key).toBe(true);
  }
});

it('names only keys a query reads, and the sync event uses it', () => {
  const all = sources(SRC).map((f) => readFileSync(f, 'utf-8')).join('\n');
  const read = new Set<string>();
  for (const m of all.matchAll(/queryKey:\s*\[\s*'([^']+)'/g)) {
    const before = all.slice(Math.max(0, m.index - 30), m.index);
    if (!/Queries\(\s*\{\s*$/.test(before)) read.add(m[1]);
  }
  expect(PBX_SYNC_QUERY_KEYS.filter((key) => !read.has(key))).toEqual([]);
  const ws = readFileSync(join(SRC, 'hooks', 'useWebSocket.ts'), 'utf-8');
  expect(ws).toContain('refreshAfterPbxSync(queryClient)');
  expect(ws).not.toMatch(/'voip-(extensions|trunks)'/);
});
