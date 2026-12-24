// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The tabs load up to 2,000 rows of a list. Drawn at once they froze the page: 200 at first, the rest on request. */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { mikrotikApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { MikroTikIpTab } from '../MikroTikIpTab';

vi.setConfig({ testTimeout: 60_000 });
afterEach(() => vi.restoreAllMocks());

const list = (items: unknown[], total = items.length) =>
  ({ data: { controller_id: 'c1', items, total, limit: 2000, offset: 0, fetched_at: '2026-12-22T00:00:00Z' } }) as never;
const routes = (count: number) =>
  Array.from({ length: count }, (_, i) => ({ '.id': `*${i}`, 'dst-address': `10.${i >> 8}.${i & 255}.0/24`, gateway: '192.0.2.1', static: true }));

function open(items: unknown[], total?: number) {
  vi.spyOn(mikrotikApi, 'getIPAddresses').mockResolvedValue(list([]));
  vi.spyOn(mikrotikApi, 'getIPPools').mockResolvedValue(list([]));
  vi.spyOn(mikrotikApi, 'getRoutes').mockResolvedValue(list(items, total));
  renderWithProviders(<MikroTikIpTab controllerId="c1" isActive gatewayName="edge" />);
}

it('draws the first 200 routes, says how many are left, and draws the others on request', async () => {
  const user = userEvent.setup();
  open(routes(450), 3000);
  expect(await screen.findByText('10.0.199.0/24')).toBeInTheDocument();
  expect(screen.queryByText('10.0.200.0/24')).not.toBeInTheDocument();
  expect(screen.getByText('250 not shown')).toBeInTheDocument();
  // The router has more than the server gives of them.
  expect(screen.getByText(/450.*3,000/)).toBeInTheDocument();

  await user.click(screen.getByRole('button', { name: 'Show 200 more' }));
  expect(screen.getByText('10.1.143.0/24')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Show 50 more' }));
  expect(screen.getByText('10.1.193.0/24')).toBeInTheDocument();
  expect(screen.queryByText(/not shown/)).not.toBeInTheDocument();
});

it('has no such row under a list that fits', async () => {
  open(routes(3));
  expect(await screen.findByText('10.0.2.0/24')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Show all' })).not.toBeInTheDocument();
});
