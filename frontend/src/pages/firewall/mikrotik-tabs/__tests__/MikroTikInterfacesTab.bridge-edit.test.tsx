// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The bridge edit sends what changed, like the other MikroTik edits since 2026-12-08. It sent the whole form minus its
 * empty fields: an emptied comment stayed on the router while the page said saved, and the name and MTU were sent
 * again. An emptied comment now goes as "" (RouterOS clears it); an emptied MTU is not staged.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikInterfacesTab } from '../MikroTikInterfacesTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

const emptyList = { data: { controller_id: 'c1', items: [], fetched_at: '', limit: 200, offset: 0, total: 0 } };

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getEthernet: vi.fn(),
      getBridges: vi.fn(),
      getAllInterfaces: vi.fn(),
      createBridge: vi.fn(),
      updateBridge: vi.fn(() => Promise.resolve({ data: {} })),
      deleteBridge: vi.fn(),
      toggleInterface: vi.fn(),
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  (mikrotikApi.getEthernet as unknown as Mock).mockResolvedValue(emptyList);
  (mikrotikApi.getAllInterfaces as unknown as Mock).mockResolvedValue(emptyList);
  (mikrotikApi.getBridges as unknown as Mock).mockResolvedValue({
    data: { ...emptyList.data, total: 1, items: [{ '.id': '*B', name: 'bridge-lan', mtu: 1500, comment: 'lan ports' }] },
  });
});

async function openEdit() {
  renderWithProviders(<MikroTikInterfacesTab controllerId="c1" isActive={true} gatewayName="edge-rtr-1" />);
  fireEvent.click(await screen.findByRole('button', { name: 'Edit bridge bridge-lan' }));
  return (await screen.findByLabelText('Comment')) as HTMLInputElement;
}

it('stages an emptied comment as empty, and nothing else', async () => {
  const comment = await openEdit();
  expect(comment.value).toBe('lan ports');
  fireEvent.change(comment, { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
  await waitFor(() => expect(mikrotikApi.updateBridge).toHaveBeenCalledWith('c1', '*B', { comment: '' }));
});

it('does not stage an emptied MTU', async () => {
  await openEdit();
  fireEvent.change(screen.getByLabelText('MTU (optional)'), { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
  expect(await screen.findByText('This field cannot be cleared from here')).toBeInTheDocument();
  expect((mikrotikApi.updateBridge as unknown as Mock).mock.calls).toHaveLength(0);
});
