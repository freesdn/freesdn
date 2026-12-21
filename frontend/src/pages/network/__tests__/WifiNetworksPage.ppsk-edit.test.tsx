// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Omada PPSK networks now read `security: "ppsk"` (backend row 60). The SSID write has no PPSK mode and the form has
 * no PPSK option, so an edit would be refused or would change the network's security. Edit is off for such a
 * network, with the reason shown in the menu item and under the detail header (a disabled control shows no hover
 * text); other networks edit as before.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import WifiNetworksPage, { isEditableSecurity } from '../WifiNetworksPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    networkApi: {
      ...actual.networkApi,
      wifi: { list: vi.fn(), get: vi.fn(), create: vi.fn(), update: vi.fn(), delete: vi.fn(), toggle: vi.fn() },
    },
  };
});

const BASE = { enabled: true, band: 'both', hidden: false };
const PPSK = { ...BASE, id: 'w-p', ssid: 'Staff keys', security: 'ppsk' };
const PSK = { ...BASE, id: 'w-g', ssid: 'Guest', security: 'wpa2_personal' };

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items: [PPSK, PSK], total: 2 } } as never);
});

it('turns Edit off for a PPSK network and says why', async () => {
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
  await user.click(await screen.findByRole('button', { name: 'Actions for Staff keys' }));
  const edit = await screen.findByRole('menuitem', { name: /Edit/ });
  expect(edit).toHaveAttribute('data-disabled');
  // Visible in the item: a disabled menu item shows no hover text (review 2026-12-19).
  expect(edit).toHaveTextContent('Changed on the controller');
  await user.click(edit);
  expect(screen.queryByRole('dialog', { name: /Edit/ })).not.toBeInTheDocument();
});

it('keeps Edit on for other networks', async () => {
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
  await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
  const edit = await screen.findByRole('menuitem', { name: /Edit/ });
  expect(edit).not.toHaveAttribute('data-disabled');
});

it('only PPSK is not editable', () => {
  expect(isEditableSecurity('ppsk')).toBe(false);
  for (const s of ['wpa2_personal', 'wpa2_enterprise', 'open', undefined]) expect(isEditableSecurity(s)).toBe(true);
});

it('says why under the detail header of a PPSK network', async () => {
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
  await user.click(await screen.findByText('Staff keys'));
  expect(await screen.findByText(/PPSK networks are changed on the controller/)).toBeVisible();
});
