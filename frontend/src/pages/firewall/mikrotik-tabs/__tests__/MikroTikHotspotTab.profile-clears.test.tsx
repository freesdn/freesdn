// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A hotspot user profile edit may empty its rate limit, idle timeout and shared users: RouterOS 7.25.2 reads them as
 * no limit, none and unlimited (main agent's lab check, 0b2605ce7). Its session timeout the router refuses, so the
 * dialog does not stage an emptied one.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikHotspotTab } from '../MikroTikHotspotTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getHotspotServers: vi.fn(),
      getHotspotUserProfiles: vi.fn(),
      getHotspotActive: vi.fn(),
      createHotspotServer: vi.fn(),
      updateHotspotServer: vi.fn(),
      deleteHotspotServer: vi.fn(),
      createHotspotUserProfile: vi.fn(),
      updateHotspotUserProfile: vi.fn(() => Promise.resolve({ data: {} })),
      deleteHotspotUserProfile: vi.fn(),
    },
  };
});

const list = (items: unknown[]) => ({
  data: { controller_id: 'c1', items, fetched_at: '', limit: 200, offset: 0, total: items.length },
});

beforeEach(() => {
  vi.clearAllMocks();
  (mikrotikApi.getHotspotServers as unknown as Mock).mockResolvedValue(list([]));
  (mikrotikApi.getHotspotActive as unknown as Mock).mockResolvedValue(list([]));
  (mikrotikApi.getHotspotUserProfiles as unknown as Mock).mockResolvedValue(list([
    { '.id': '*P', name: 'guests', 'rate-limit': '2M/10M', 'session-timeout': '1h', 'idle-timeout': '5m', 'shared-users': 2 },
  ]));
});

async function openEdit() {
  renderWithProviders(<MikroTikHotspotTab controllerId="c1" isActive={true} />);
  fireEvent.click(await screen.findByRole('button', { name: 'Edit hotspot profile guests' }));
  return (await screen.findByLabelText('Rate limit (rx/tx)')) as HTMLInputElement;
}

it('stages an emptied rate limit and shared users as empty', async () => {
  const rate = await openEdit();
  expect(rate.value).toBe('2M/10M');
  fireEvent.change(rate, { target: { value: '' } });
  fireEvent.change(screen.getByLabelText('Shared users'), { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: /Stage update/i }));
  await waitFor(() =>
    expect(mikrotikApi.updateHotspotUserProfile).toHaveBeenCalledWith('c1', '*P', { 'rate-limit': '', 'shared-users': '' }),
  );
});

it('does not stage an emptied session timeout', async () => {
  await openEdit();
  fireEvent.change(screen.getByLabelText('Session timeout'), { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: /Stage update/i }));
  expect(await screen.findByText('This field cannot be cleared from here')).toBeInTheDocument();
  expect((mikrotikApi.updateHotspotUserProfile as unknown as Mock).mock.calls).toHaveLength(0);
});
