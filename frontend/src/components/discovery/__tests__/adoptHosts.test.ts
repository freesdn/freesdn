// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server takes at most 100 hosts in one bulk adoption (discovery.py, BulkAdoptRequest) and refuses the whole
 * request past that. "Select all" on the hosts of a /24 sent more, and none was adopted.
 */
import { afterEach, expect, it, vi } from 'vitest';
import { discoveryApi } from '@/lib/api/discovery';
import { adoptHosts } from '../adoptHosts';

const hosts = (n: number) => Array.from({ length: n }, (_, i) => ({ site_id: 's1', ip_address: `10.0.${i >> 8}.${i & 255}`, name: `h${i}` }));
const all = (sent: unknown[]) => ({ data: { total: sent.length, succeeded: sent.length, failed: 0, results: [] } }) as never;

afterEach(() => vi.restoreAllMocks());

it('sends any number of hosts, at most 100 at a time', async () => {
  const send = vi.spyOn(discoveryApi, 'bulkAdoptDevices').mockImplementation(async (sent) => all(sent));
  expect(await adoptHosts(hosts(230))).toMatchObject({ total: 230, succeeded: 230, failed: 0 });
  expect(send.mock.calls.map(([sent]) => sent.length)).toEqual([100, 100, 30]);
});

it('counts the hosts of a refused request as failed, with the reason, and goes on', async () => {
  vi.spyOn(discoveryApi, 'bulkAdoptDevices').mockRejectedValueOnce(new Error('busy')).mockImplementation(async (sent) => all(sent));
  const reply = await adoptHosts(hosts(130));
  expect(reply).toMatchObject({ total: 130, succeeded: 30, failed: 100 });
  expect(reply.results).toHaveLength(100);
  expect(reply.results[0]).toEqual({ ip_address: '10.0.0.0', status: 'failed', error: 'busy' });
});

it('fails as one when every request was refused', async () => {
  vi.spyOn(discoveryApi, 'bulkAdoptDevices').mockRejectedValue(new Error('busy'));
  await expect(adoptHosts(hosts(130))).rejects.toThrow('busy');
});
