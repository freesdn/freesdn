// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A VLAN that the controller refused read like the one in force (E1272): the record has the new number, and only
 * `vlan_in_force` beside it says that the network still uses another one, or that FreeSDN knows of none.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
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

const REFUSED = 'The controller has not taken it.';
const STILL = 'The controller has not taken it. VLAN 30 is still in use.';
const NETWORKS: [string, number | null, string | null | undefined, string, string | undefined][] = [
  ['Net-refused', 40, '30', 'VLAN 40', STILL],
  ['Net-before-unknown', 40, '', 'VLAN 40', REFUSED],
  ['Net-taken', 40, null, 'VLAN 40', undefined],
  ['Net-old-server', 40, undefined, 'VLAN 40', undefined],
  ['Net-several', null, '10,20', 'VLAN 10,20', undefined],
];

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [], total: 0 } } as never);
  const items = NETWORKS.map(([ssid, vlan_id, vlan_in_force]) => ({
    id: ssid, ssid, vlan_id, vlan_in_force, band: 'both', security: 'wpa2_personal', enabled: true, hidden: false,
  }));
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items, total: items.length } } as never);
});
afterEach(() => { vi.restoreAllMocks(); });

it.each(NETWORKS)('%s: the list and the details say which VLAN is in use', async (ssid, _id, _inForce, vlan, note) => {
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />);
  const row = (await screen.findByText(ssid)).closest('tr') as HTMLElement;
  expect(within(row).getByText(vlan)).toBeInTheDocument();
  if (note) expect(within(row).getByText(note)).toBeInTheDocument();
  else expect(row.textContent).not.toContain(REFUSED);

  await user.click(screen.getByText(ssid));
  expect(await screen.findByText('Features & settings')).toBeInTheDocument();
  expect(screen.getByText(vlan)).toBeInTheDocument();
  if (note) expect(screen.getByText(note)).toBeInTheDocument();
  else expect(screen.queryByText(new RegExp(REFUSED))).not.toBeInTheDocument();
});

it('the export says it, too', async () => {
  const user = userEvent.setup();
  let file: Blob | undefined;
  URL.createObjectURL = (b) => { file = b as Blob; return 'blob:x'; };
  URL.revokeObjectURL = () => {};
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  renderWithProviders(<WifiNetworksPage />);
  await screen.findByText('Net-refused');
  await user.click(screen.getByRole('button', { name: /export/i }));
  const text = await file!.text();
  expect(text).toContain(`40: ${STILL}`);
  expect(text).toMatch(/Net-taken,true,wpa2_personal,both,40,/);
});
