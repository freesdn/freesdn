// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GATEWAY-34: the demo keeps its storage and Proxmox changes in a second list. Two handlers for that list stood
 * behind the ones that answer first, so the demo's TrueNAS and Proxmox queues were always empty.
 */
import { describe, expect, it } from 'vitest';
import { demoStagedChanges } from '@/demo/fixtures';
import { demoAxiosAdapter } from '@/demo/mockApi';
import type { InternalAxiosRequestConfig } from 'axios';

type Row = { id: string; status: string };
const read = async (url: string, params?: Record<string, unknown>): Promise<Row[]> =>
  (await demoAxiosAdapter({ url, method: 'get', params, headers: {} } as InternalAxiosRequestConfig)).data as Row[];
const ids = (rows: Row[]) => rows.map((r) => r.id).sort();
const staged = (prefix: string, pendingOnly: boolean) =>
  ids(demoStagedChanges.filter((c) => c.feature.startsWith(prefix) && (!pendingOnly || c.status === 'pending')));

describe('the demo queue', () => {
  const truenas = demoStagedChanges.find((c) => c.feature.startsWith('storage.'))!.controller_id;
  const proxmox = demoStagedChanges.find((c) => c.feature.startsWith('proxmox.'))!.controller_id;

  it('lists the storage changes on the Pending changes page', async () => {
    expect(staged('storage.', true).length).toBeGreaterThan(0);
    expect(ids(await read(`/gateway-storage/${truenas}/changes`))).toEqual(staged('storage.', true));
  });

  it('lists them in the drawer of their own controller', async () => {
    expect(ids(await read(`/gateway-vpn/changes/by-gateway/${truenas}`, { status: 'all' }))).toEqual(staged('storage.', false));
    expect(ids(await read(`/gateway-vpn/changes/by-gateway/${proxmox}`, { status: 'all' }))).toEqual(
      expect.arrayContaining(staged('proxmox.', false)),
    );
  });
});
