// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the VoIP page read every PBX's queues and trunks every 30 s behind every tab, though only the
 * dashboard (both) and the Queues tab show them. They refresh only there now.
 */
import type { AxiosResponse } from 'axios';
import { act, cleanup } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import VoIPPage from '../VoIPPage';

const PBX_ID = 'a1111111-1111-4111-8111-111111111111';
const oldAdapter = api.defaults.adapter;
const urls: string[] = [];

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  urls.length = 0;
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const url = String(config.url).replace(/\/$/, '');
    urls.push(url);
    const data = url === '/voip/pbx' ? { items: [{ id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', is_active: true }], total: 1 } : { items: [], total: 0 };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
  vi.useRealTimers();
});

const reads = (part: string) => urls.filter((u) => u.endsWith(`/voip/pbx/${PBX_ID}/${part}`)).length;

async function readsOver61s(path: string) {
  renderWithProviders(<VoIPPage />, { initialPath: path });
  await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
  const before = { queues: reads('queues'), trunks: reads('trunks') };
  await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
  return { queues: reads('queues') - before.queues, trunks: reads('trunks') - before.trunks };
}

it('queues and trunks are not re-read behind the Phones tab', async () => {
  expect(await readsOver61s('/voip/phones')).toEqual({ queues: 0, trunks: 0 });
});

it('the Queues tab keeps its queues fresh', async () => {
  const { queues, trunks } = await readsOver61s('/voip/queues');
  expect(queues).toBeGreaterThan(0);
  expect(trunks).toBe(0);
});
