// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A stat whose read failed reads "-", not 0, and the page says some data failed to load. Until 2026-12-08 a failed
 * VPN or IDS stats read showed "VPN up 0" and "IDS alerts 0" (and 0 critical), the same as a quiet firewall.
 */
import { expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import FirewallPage from '../FirewallPage';
import { renderWithProviders } from '@/test-utils';

const failed = () =>
  Object.assign(new Error('Request failed'), { isAxiosError: true, response: { status: 502, data: { detail: 'down' } } });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: {
      getAll: vi.fn().mockResolvedValue({ data: [] }),
      getSummary: vi.fn().mockResolvedValue({ data: null }),
    },
    firewallApi: {
      getRules: vi.fn().mockResolvedValue({ data: [] }),
      getNATRules: vi.fn().mockResolvedValue({ data: [] }),
      getVPNTunnels: vi.fn().mockResolvedValue({ data: [] }),
      getVPNStats: vi.fn(async () => { throw failed(); }),
      getAlerts: vi.fn().mockResolvedValue({ data: [] }),
      getAlertStats: vi.fn(async () => { throw failed(); }),
      getLogs: vi.fn().mockResolvedValue({ data: [] }),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

const statValue = (title: string) =>
  screen.getAllByText(title, { selector: 'p' })[0].closest('[data-testid="stat-card-body"]')?.textContent ?? '';

it('shows a failed VPN or IDS stats read as "-" with the partial-load notice, not as 0', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  expect(await screen.findByText('Some data failed to load. Results may be incomplete.')).toBeInTheDocument();
  await waitFor(() => expect(statValue('IDS alerts')).toContain('-'));
  expect(statValue('IDS alerts')).not.toMatch(/\d/);
  const vpn = screen.queryAllByText(/^VPN (up|connected)$/, { selector: 'p' })[0];
  expect(vpn.closest('[data-testid="stat-card-body"]')?.textContent).not.toMatch(/\d/);
});
