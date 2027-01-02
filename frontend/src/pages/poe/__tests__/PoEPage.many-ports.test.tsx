// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * 300 switches have more than 5,000 ports. The page drew a row for each of them: with 5,240 it was frozen for 2.3 s
 * when it opened and for 3 s while somebody typed in the search.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { configure, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import PoEPage from '../PoEPage';
import { poeApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, poeApi: Object.fromEntries(Object.keys(actual.poeApi).map((k) => [k, vi.fn()])) };
});

configure({ asyncUtilTimeout: 5000 });
const poe = vi.mocked(poeApi);
const PORTS = Array.from({ length: 400 }, (_, i) => ({
  port_id: `p-${i + 1}`, port_index: i + 1, port_name: `Port ${i + 1}`, device_id: 'sw-1', device_name: 'Core', poe_enabled: true,
  poe_mode: 'auto', poe_status: 'delivering', power_draw: 5, power_limit: 30, power_class: 3, voltage: 52,
}));

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: 's1' });
  poe.listSwitches.mockResolvedValue({ data: [{
    device_id: 'sw-1', device_name: 'Core', model: 'SG3428', power_budget: 100, power_used: 90, power_available: 10, power_percentage: 90,
    total_poe_ports: 400, active_poe_ports: 400, disabled_poe_ports: 0, fault_poe_ports: 0, near_budget: false, over_budget: false,
  }] } as never);
  poe.listPorts.mockResolvedValue({ data: PORTS } as never);
  poe.listSchedules.mockResolvedValue({ data: [] } as never);
  renderWithProviders(<PoEPage />, { initialPath: '/poe/ports', routePath: '/poe/:tab' });
});

it('draws one page of the ports, says how many there are, and finds a port of a later page', async () => {
  expect(await screen.findByRole('cell', { name: 'Port 1' })).toBeInTheDocument();
  expect(screen.getAllByRole('row').length).toBeLessThan(30);
  expect(screen.getByText(/of 400 ports/)).toBeInTheDocument();
  await userEvent.setup().type(screen.getByRole('textbox'), 'Port 387');
  expect(await screen.findByRole('cell', { name: 'Port 387' })).toBeInTheDocument();
});

it('keeps the ticks of the page before', async () => {
  const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: 'Bulk select' }));
  await user.click(await screen.findByRole('checkbox', { name: 'Select Port 1, Core' }));
  await user.click(screen.getByRole('button', { name: /next page/i }));
  await user.click(await screen.findByRole('checkbox', { name: 'Select Port 26, Core' }));
  expect(screen.getByRole('button', { name: 'Disable (2)' })).toBeInTheDocument();
});
