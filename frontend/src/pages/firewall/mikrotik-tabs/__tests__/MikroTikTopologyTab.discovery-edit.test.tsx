// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The neighbor discovery settings dialog sends what changed. An emptied protocol switches discovery off: RouterOS
 * 7.25.2 takes protocol "" (main agent's lab check, 3d0db6bf4), so it is staged as "". An emptied interface list the
 * router reads as a name prefix, so it is not staged. Until 2026-12-08 both were left out and the router kept them.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikTopologyTab } from '../MikroTikTopologyTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      buildTopology: vi.fn(() => Promise.resolve({ data: { controller_id: 'c1', nodes: [], edges: [], fetched_at: '' } })),
      getNeighbors: vi.fn(() => Promise.resolve({ data: [] })),
      getNeighborDiscoverySettings: vi.fn(),
      getLldpInterfaces: vi.fn(() => Promise.resolve({ data: [] })),
      updateNeighborDiscoverySettings: vi.fn(() => Promise.resolve({ data: {} })),
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  (mikrotikApi.getNeighborDiscoverySettings as unknown as Mock).mockResolvedValue({
    data: { protocol: 'cdp,lldp,mndp', 'discover-interface-list': 'static' },
  });
});

async function openDialog() {
  renderWithProviders(<MikroTikTopologyTab controllerId="c1" isActive={true} />);
  const edit = await screen.findByRole('button', { name: /Edit settings/i });
  await waitFor(() => expect(edit).toBeEnabled());
  fireEvent.click(edit);
  return (await screen.findByLabelText('Protocols enabled')) as HTMLInputElement;
}

it('stages an emptied protocol as empty: discovery off', async () => {
  const protocol = await openDialog();
  expect(protocol.value).toBe('cdp,lldp,mndp');
  fireEvent.change(protocol, { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
  await waitFor(() => expect(mikrotikApi.updateNeighborDiscoverySettings).toHaveBeenCalledWith('c1', { protocol: '' }));
});

it('does not stage an emptied interface list', async () => {
  await openDialog();
  fireEvent.change(screen.getByLabelText('Interface list'), { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
  expect(await screen.findByText('This field cannot be cleared from here')).toBeInTheDocument();
  expect((mikrotikApi.updateNeighborDiscoverySettings as unknown as Mock).mock.calls).toHaveLength(0);
});
