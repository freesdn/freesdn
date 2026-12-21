// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Recorded on the lab CHR (RouterOS 7.25, main agent 2026-12-08): RouterOS keeps no comment on a hotspot server and
 * refuses a create or edit that sets one, and it creates a server switched off when the change does not say
 * otherwise. Until 2026-12-08 the server form offered a Comment (so a create with one could never apply) and the tab
 * had no way to switch a server on, so every server made here stayed off. The form has no comment now, and each row
 * stages `{ disabled: "false" }` or `{ disabled: "true" }` to switch the server on or off.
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
      createHotspotServer: vi.fn(() => Promise.resolve({ data: {} })),
      updateHotspotServer: vi.fn(() => Promise.resolve({ data: {} })),
      deleteHotspotServer: vi.fn(),
      createHotspotUserProfile: vi.fn(),
      updateHotspotUserProfile: vi.fn(),
      deleteHotspotUserProfile: vi.fn(),
    },
  };
});

const list = (items: unknown[]) => ({
  data: { controller_id: 'c1', items, fetched_at: '', limit: 200, offset: 0, total: items.length },
});

beforeEach(() => {
  vi.clearAllMocks();
  (mikrotikApi.getHotspotServers as unknown as Mock).mockResolvedValue(list([
    { '.id': '*1', name: 'guest', interface: 'ether3', 'address-pool': 'hs-pool', profile: 'default', disabled: 'true' },
    { '.id': '*2', name: 'lobby', interface: 'ether4', disabled: 'false' },
  ]));
  (mikrotikApi.getHotspotUserProfiles as unknown as Mock).mockResolvedValue(list([]));
  (mikrotikApi.getHotspotActive as unknown as Mock).mockResolvedValue(list([]));
});

it('switches a server on or off from its row', async () => {
  renderWithProviders(<MikroTikHotspotTab controllerId="c1" isActive={true} />);
  fireEvent.click(await screen.findByRole('button', { name: 'Switch on hotspot server guest' }));
  await waitFor(() => expect(mikrotikApi.updateHotspotServer).toHaveBeenCalledWith('c1', '*1', { disabled: 'false' }));
  fireEvent.click(screen.getByRole('button', { name: 'Switch off hotspot server lobby' }));
  await waitFor(() => expect(mikrotikApi.updateHotspotServer).toHaveBeenCalledWith('c1', '*2', { disabled: 'true' }));
});

it('the server form has no comment, and a new server is said to start switched off', async () => {
  renderWithProviders(<MikroTikHotspotTab controllerId="c1" isActive={true} />);
  fireEvent.click((await screen.findAllByRole('button', { name: 'Add server' }))[0]);
  expect(await screen.findByText(/RouterOS creates the server switched off/)).toBeTruthy();
  expect(screen.queryByLabelText('Comment')).toBeNull();
  fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'cafe' } });
  fireEvent.change(screen.getByLabelText('Interface'), { target: { value: 'ether5' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage create' }));
  await waitFor(() => expect(mikrotikApi.createHotspotServer).toHaveBeenCalledWith('c1', { name: 'cafe', interface: 'ether5' }));
});
