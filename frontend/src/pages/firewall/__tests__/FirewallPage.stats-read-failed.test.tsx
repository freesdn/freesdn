// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A stat whose read failed reads "-", not 0, and the page says some data failed to load. Until 2026-12-08 a failed
 * VPN stats read showed "VPN up 0", the same as a quiet firewall.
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
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

const statValue = (title: string) =>
  screen.getAllByText(title, { selector: 'p' })[0].closest('[data-testid="stat-card-body"]')?.textContent ?? '';

it('shows a failed VPN stats read as "-" with the partial-load notice, not as 0', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall' });
  expect(await screen.findByText('Some data failed to load. Results may be incomplete.')).toBeInTheDocument();
  for (const title of ['VPN up', 'VPN connected']) {
    await waitFor(() => expect(statValue(title)).toContain('-'));
    expect(statValue(title)).not.toMatch(/\d/);
  }
});
