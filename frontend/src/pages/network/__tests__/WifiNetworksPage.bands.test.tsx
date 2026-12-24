// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The band filter compared words: "5 GHz" left out every network on 2.4 and 5 GHz, and 6 GHz was no choice. A network
 * on all three bands ("all" from Omada and UniFi) was labelled "2.4 / 5 GHz", and the edit form of one on 6 GHz only
 * had an empty band (2026-12-23).
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import WifiNetworksPage from '../WifiNetworksPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    networkApi: {
      ...actual.networkApi,
      vlans: { list: vi.fn(), get: vi.fn(), create: vi.fn(), update: vi.fn(), delete: vi.fn() },
      wifi: { list: vi.fn(), get: vi.fn(), create: vi.fn(), update: vi.fn(), delete: vi.fn(), toggle: vi.fn() },
    },
  };
});

const NETWORKS = { 'Net-two': '2.4ghz', 'Net-five': '5ghz', 'Net-six': '6ghz', 'Net-both': 'both', 'Net-all': 'all' };

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [], total: 0 } } as never);
  const items = Object.entries(NETWORKS).map(([ssid, band]) => ({ id: ssid, ssid, band, security: 'wpa2_personal', enabled: true, hidden: false }));
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items, total: items.length } } as never);
});

const shown = () => Object.keys(NETWORKS).filter((ssid) => screen.queryByText(ssid));

it.each([
  ['2.4 GHz', ['Net-two', 'Net-both', 'Net-all']],
  ['5 GHz', ['Net-five', 'Net-both', 'Net-all']],
  ['6 GHz', ['Net-six', 'Net-all']],
  ['Dual band', ['Net-both', 'Net-all']],
])('the filter %s finds every network that sends on it', async (choice, networks) => {
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />);
  await screen.findByText('Net-two');
  await user.click(screen.getByRole('combobox', { name: 'Band' }));
  await user.click(await screen.findByRole('option', { name: choice }));
  expect(shown()).toEqual(networks);
});

it('names the three bands, and the band of a 6 GHz network in its form', async () => {
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />);
  expect(await screen.findByText('2.4 / 5 / 6 GHz')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Actions for Net-six' }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  expect(within(await screen.findByRole('dialog')).getByRole('combobox', { name: 'Band' })).toHaveTextContent('6 GHz only');
});
