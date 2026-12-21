// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A MikroTik edit is a RouterOS PATCH: a property the body leaves out stays. Until 2026-12-08 the DHCP, DNS, route and
 * pool edit dialogs sent the whole form minus its empty fields, so an emptied comment or lease time stayed on the
 * router while the page said saved, and every unchanged field was sent again (undoing a change made on the router
 * since the dialog opened). An edit now sends only what changed; an emptied comment goes as "" (RouterOS clears it);
 * another emptied field is not staged and the dialog says FreeSDN cannot clear it yet.
 */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MikroTikDhcpTab } from '../MikroTikDhcpTab';
import { routerosEdit, givenFields } from '../_shared/routerosEdit';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    mikrotikApi: {
      getDHCPServers: vi.fn(),
      getDHCPLeases: vi.fn(() =>
        Promise.resolve({ data: { controller_id: 'c1', items: [], fetched_at: '', limit: 200, offset: 0, total: 0 } }),
      ),
      createDHCPServer: vi.fn(),
      updateDHCPServer: vi.fn(() => Promise.resolve({ data: {} })),
      deleteDHCPServer: vi.fn(),
      makeLeaseStatic: vi.fn(),
      createStaticLease: vi.fn(),
      updateStaticLease: vi.fn(),
      deleteStaticLease: vi.fn(),
    },
  };
});

describe('routerosEdit', () => {
  const before = { name: 'lan', 'lease-time': '30m', comment: 'office' };
  it('sends only what changed', () => {
    expect(routerosEdit({ ...before, 'lease-time': '1h' }, before)).toEqual({ payload: { 'lease-time': '1h' }, kept: [] });
  });
  it('clears an emptied comment and refuses another emptied field', () => {
    expect(routerosEdit({ ...before, comment: '' }, before)).toEqual({ payload: { comment: '' }, kept: [] });
    expect(routerosEdit({ ...before, 'lease-time': '' }, before).kept).toEqual(['lease-time']);
  });
  it('a create leaves out empty fields', () => {
    expect(givenFields({ name: 'lan', comment: '' })).toEqual({ name: 'lan' });
  });
});

describe('DHCP server edit', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (mikrotikApi.getDHCPServers as unknown as Mock).mockResolvedValue({
      data: {
        controller_id: 'c1',
        fetched_at: '',
        limit: 200,
        offset: 0,
        total: 1,
        items: [
          { '.id': '*1', name: 'lan', interface: 'bridge', 'address-pool': 'lan-pool', 'lease-time': '30m', comment: 'office' },
        ],
      },
    });
  });

  async function openEdit() {
    renderWithProviders(<MikroTikDhcpTab controllerId="c1" isActive={true} />);
    fireEvent.click(await screen.findByRole('button', { name: /Edit.*lan/i }));
    return (await screen.findByLabelText(/Comment/i)) as HTMLInputElement;
  }

  it('stages an emptied comment as empty, and nothing else', async () => {
    const comment = await openEdit();
    expect(comment.value).toBe('office');
    fireEvent.change(comment, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
    await waitFor(() =>
      expect(mikrotikApi.updateDHCPServer).toHaveBeenCalledWith('c1', '*1', { comment: '' }),
    );
  });

  it('does not stage an emptied lease time, and says why', async () => {
    await openEdit();
    fireEvent.change(screen.getByLabelText(/Lease time/i), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Stage update' }));
    expect(await screen.findByText('This field cannot be cleared from here')).toBeInTheDocument();
    // What the lab CHR showed: an empty time is refused (not kept, as the toast said until 2026-12-08).
    expect(screen.getByText(/RouterOS does not take lease-time empty/)).toBeInTheDocument();
    expect((mikrotikApi.updateDHCPServer as unknown as Mock).mock.calls).toHaveLength(0);
  });
});
