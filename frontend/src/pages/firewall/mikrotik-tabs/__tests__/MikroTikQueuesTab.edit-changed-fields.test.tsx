// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The simple queue edit sends what changed (as the DHCP, DNS, route and pool edits since the entry before). Until
 * 2026-12-08 it sent the whole form minus its empty fields: an emptied parent stayed on the router while the page said
 * saved, and every unchanged field was sent again. The hotspot server and user profile edits got the same fix.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikQueuesTab } from '../MikroTikQueuesTab';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getSimpleQueues: vi.fn(),
      getQueueTree: vi.fn(() =>
        Promise.resolve({ data: { controller_id: 'c1', items: [], fetched_at: '', limit: 200, offset: 0, total: 0 } }),
      ),
      createSimpleQueue: vi.fn(),
      updateSimpleQueue: vi.fn(() => Promise.resolve({ data: {} })),
      deleteSimpleQueue: vi.fn(),
    },
  };
});

beforeEach(() => {
  vi.clearAllMocks();
  (mikrotikApi.getSimpleQueues as unknown as Mock).mockResolvedValue({
    data: {
      controller_id: 'c1',
      fetched_at: '',
      limit: 200,
      offset: 0,
      total: 1,
      items: [
        {
          '.id': '*7',
          name: 'guest-cap',
          target: '192.0.2.0/24',
          'max-limit': '10M/50M',
          priority: '8/8',
          parent: 'all-guests',
          comment: 'lobby',
        },
      ],
    },
  });
});

async function openEdit() {
  renderWithProviders(<MikroTikQueuesTab controllerId="c1" isActive={true} />);
  fireEvent.click(await screen.findByRole('button', { name: 'Edit simple queue guest-cap' }));
  return (await screen.findByLabelText('Max limit up')) as HTMLInputElement;
}

it('stages only the changed limit', async () => {
  const up = await openEdit();
  fireEvent.change(up, { target: { value: '20M' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
  await waitFor(() =>
    expect(mikrotikApi.updateSimpleQueue).toHaveBeenCalledWith('c1', '*7', { 'max-limit': '20M/50M' }),
  );
});

it('does not stage an emptied parent, and says why', async () => {
  await openEdit();
  fireEvent.change(screen.getByLabelText('Parent'), { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
  expect(await screen.findByText('This field cannot be cleared from here')).toBeInTheDocument();
  expect((mikrotikApi.updateSimpleQueue as unknown as Mock).mock.calls).toHaveLength(0);
});
