// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A subscription key Proxmox VE calls "invalid" (moved to other hardware, for one) read "Expired", which sends the
 * operator to renew a key that is paid for. A suspended one was in no card, and in English in every language.
 */
import { expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { SubscriptionsTab } from '../SubscriptionsTab';

const api = vi.hoisted(() => ({ getNodeSubscription: vi.fn() }));
vi.mock('@/lib/api', async (importOriginal) => ({ ...(await importOriginal<object>()), hypervisorApi: api }));

it('tells an expired, a not valid and a suspended key apart, and counts all three as not usable', async () => {
  const states: Record<string, string> = { pve1: 'expired', pve2: 'invalid', pve3: 'suspended', pve4: 'active' };
  api.getNodeSubscription.mockImplementation(async (_controller: string, node: string) => ({ data: { status: states[node], nextduedate: node === 'pve4' ? '2027-01-14' : undefined } }));
  renderWithProviders(<SubscriptionsTab controllerId="c1" nodes={Object.keys(states).map((node) => ({ node, status: 'online' })) as never} />);
  const row = async (node: string) => within((await screen.findByText(node)).closest('tr') as HTMLElement);
  expect((await row('pve1')).getByText('Expired')).toBeInTheDocument();
  expect((await row('pve2')).getByText('Not valid')).toBeInTheDocument();
  expect((await row('pve3')).getByText('Suspended')).toBeInTheDocument();
  // Every other date of the page is written as the language writes it; this one was "2027-01-14".
  expect((await row('pve4')).getByText('Jan 14, 2027')).toBeInTheDocument();
  expect(screen.getByText('Expired, not valid or suspended').previousElementSibling).toHaveTextContent('3');
});
