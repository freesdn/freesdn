// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The gateway summary says how many gateways failed to sync. "Sync OK" stayed green with only the number that
 * worked, so one failed gateway of four was visible only to who subtracted.
 */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import FirewallPage from '../FirewallPage';
import { gatewayApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const none = () => vi.fn().mockResolvedValue({ data: [] });
  return {
    ...actual,
    gatewayApi: { getAll: none(), getSummary: vi.fn() },
    firewallApi: {
      getRules: none(), getNATRules: none(), getVPNTunnels: none(), getAlerts: none(), getLogs: none(),
      getVPNStats: vi.fn().mockResolvedValue({ data: {} }), getAlertStats: vi.fn().mockResolvedValue({ data: {} }),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

const summary = (sync_success: number, sync_failed: number) => ({
  data: { total_gateways: 4, online: 4, offline: 0, sync_success, sync_failed, sync_idle: 0, sync_never: 0, by_vendor: {} },
});
const tile = async () => {
  await userEvent.click(await screen.findByRole('tab', { name: 'Gateways' }));
  return (await screen.findByText('Sync OK', { selector: 'p' })).closest('[data-testid="stat-card-body"]');
};

it('says how many gateways failed to sync', async () => {
  vi.mocked(gatewayApi.getSummary).mockResolvedValue(summary(3, 1) as never);
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  expect(await tile()).toHaveTextContent('1 failed');
});

it('says nothing about failures when there are none', async () => {
  vi.mocked(gatewayApi.getSummary).mockResolvedValue(summary(4, 0) as never);
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  expect(await tile()).not.toHaveTextContent('failed');
});
