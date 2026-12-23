// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, expect, it, vi } from 'vitest';
import { api } from '../client';
import { listChangesForGateway } from '../pendingChanges';

afterEach(() => vi.restoreAllMocks());

it('a queue nobody could read is an error, not an empty queue', async () => {
  vi.spyOn(api, 'get').mockRejectedValue(new Error('500'));
  await expect(listChangesForGateway('mikrotik', 'g1')).rejects.toThrow('500');
});

it('still lists what the other parts answer when one of them fails', async () => {
  let n = 0;
  vi.spyOn(api, 'get').mockImplementation(((url: string) => {
    if (url.includes('by-gateway') || n++ === 0) return Promise.reject(new Error('500'));
    return Promise.resolve({ data: n === 2 ? [{ id: 'c1', created_at: '2026-12-22T08:00:00Z' }] : [] });
  }) as never);
  await expect(listChangesForGateway('mikrotik', 'g1')).resolves.toEqual([expect.objectContaining({ id: 'c1' })]);
});
