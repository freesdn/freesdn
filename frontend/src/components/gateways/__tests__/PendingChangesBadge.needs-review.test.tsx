// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Pending Changes badge counts only pending rows, and separately shows the rows the operator must check and mark
 * resolved (an applied change with an unknown provider outcome, such as a Proxmox node reboot, or a
 * reconciliation_required one). Until 2026-12-08 it fetched only pending rows under the drawer's query key, so it
 * never showed those rows (they block later writes) and, with the drawer's full list in the shared cache, counted
 * applied and failed rows as pending.
 */
import { beforeEach, expect, it, vi, type Mock } from 'vitest';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';

import { PendingChangesBadge } from '../PendingChangesBadge';
import { listChangesForGateway, type PendingChangeResponse } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, listChangesForGateway: vi.fn() };
});
const mockList = listChangesForGateway as unknown as Mock;

const row = (id: string, status: string, extra: Partial<PendingChangeResponse> = {}) =>
  ({ id, status, feature: 'hypervisor_node', action: 'reboot', payload: {}, ...extra }) as unknown as PendingChangeResponse;

const ROWS = [
  row('a1', 'pending'),
  row('a2', 'applied'),
  row('a3', 'failed'),
  row('a4', 'applied', { provider_task: { status: 'unknown' } } as never),
  row('a5', 'applied', { provider_task: { status: 'succeeded' } } as never),
  row('a6', 'reconciliation_required'),
];

beforeEach(() => {
  mockList.mockReset().mockImplementation(async (_v: string, _g: string, params?: { status?: string }) =>
    params?.status === 'pending' ? ROWS.filter((r) => r.status === 'pending') : ROWS);
});

it('counts pending rows only and flags the rows that need review', async () => {
  renderWithProviders(
    <PendingChangesBadge vendor={'proxmox' as never} gatewayId="g1" open={false} onOpenChange={() => {}} />,
  );
  expect(await screen.findByTestId('pending-needs-review')).toHaveTextContent('2 to review');
  const button = screen.getByRole('button', { name: /1 staged, 2 to review/ });
  expect(button).toHaveAttribute('title', expect.stringContaining('could not verify'));
  // Fetched with the drawer's status, so the shared cache holds one shape.
  await waitFor(() => expect(mockList).toHaveBeenCalledWith('proxmox', 'g1', { status: 'all' }));
});

it('shows a review count even when nothing is pending', async () => {
  mockList.mockResolvedValue([row('b1', 'applied', { provider_task: { status: 'unknown' } } as never)]);
  renderWithProviders(
    <PendingChangesBadge vendor={'proxmox' as never} gatewayId="g1" open={false} onOpenChange={() => {}} />,
  );
  expect(await screen.findByTestId('pending-needs-review')).toHaveTextContent('1 to review');
});

// It used to pulse on every opening of the page and then without an end.
it('pulses when a change is added, not when the page opens, and stops by itself', async () => {
  mockList.mockResolvedValue([row('c1', 'pending')]);
  const { queryClient } = renderWithProviders(
    <PendingChangesBadge vendor={'proxmox' as never} gatewayId="g1" open={false} onOpenChange={() => {}} />,
  );
  const pulse = await screen.findByTestId('pending-pulse');
  expect(pulse).toHaveClass('hidden');
  expect(pulse).not.toHaveClass('animate-ping');

  mockList.mockResolvedValue([row('c1', 'pending'), row('c2', 'pending')]);
  await act(async () => { await queryClient.refetchQueries(); });
  await screen.findByRole('button', { name: /2 staged/ });
  expect(pulse).toHaveClass('animate-ping');
  expect(pulse).not.toHaveClass('hidden');

  fireEvent.animationEnd(pulse);
  expect(pulse).toHaveClass('hidden');
});
