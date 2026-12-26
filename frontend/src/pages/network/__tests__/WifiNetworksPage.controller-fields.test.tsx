// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An SSID on a controller: FreeSDN cannot send client isolation, band steering, fast roaming or rate limits to the
 * controller, and the backend refuses a change to them before saving (422, 117de2523). The edit dialog showed them
 * editable; they are now read-only there with the reason. An SSID without a controller keeps them editable.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import WifiNetworksPage from '../WifiNetworksPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';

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

const BASE = { id: 'w-1', ssid: 'Guest', security: 'wpa2_personal', enabled: true, band: 'both', hidden: false, rate_limit_enabled: true, rate_limit_down: 10000 };

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [], total: 0 } } as never);
});

async function openEdit(wifi: Record<string, unknown>) {
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items: [wifi], total: 1 } } as never);
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />);
  await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  const dialog = await screen.findByRole('dialog');
  return { user, dialog };
}

describe('WiFi edit: fields a controller does not take from FreeSDN', () => {
  it('are read-only with the reason on an SSID with a controller', async () => {
    const { user, dialog } = await openEdit({ ...BASE, controller_id: '0d7c1b2a-3e4f-4a5b-8c6d-7e8f9a0b1c2d' });
    await user.click(within(dialog).getByRole('tab', { name: 'Advanced' }));
    for (const name of ['Client isolation', 'Band steering', 'Fast roaming (802.11r)']) {
      expect(within(dialog).getByRole('switch', { name })).toBeDisabled();
    }
    expect(within(dialog).getByRole('note')).toHaveTextContent(/change them on the controller itself/);
    await user.click(within(dialog).getByRole('tab', { name: 'QoS' }));
    expect(within(dialog).getByRole('switch', { name: /rate limiting/i })).toBeDisabled();
    expect(within(dialog).getByRole('spinbutton', { name: /Download/ })).toBeDisabled();
  });

  it('stay editable on an SSID without a controller', async () => {
    const { user, dialog } = await openEdit(BASE);
    await user.click(within(dialog).getByRole('tab', { name: 'Advanced' }));
    expect(within(dialog).getByRole('switch', { name: 'Client isolation' })).toBeEnabled();
    expect(within(dialog).queryByRole('note')).toBeNull();
  });
});

// The create sends the controller the name, security, band, VLAN and visibility only, and answers "synced": who turned
// client isolation on here believed that guests were kept apart.
it('says on a new SSID that a controller does not get the advanced settings', async () => {
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items: [BASE], total: 1 } } as never);
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />);
  await user.click(await screen.findByRole('button', { name: 'Add network' }));
  const dialog = await screen.findByRole('dialog');
  for (const tab of ['Advanced', 'QoS']) {
    await user.click(within(dialog).getByRole('tab', { name: tab }));
    expect(within(dialog).getByRole('note')).toHaveTextContent(/A controller does not get client isolation/);
  }
  expect(within(dialog).getByRole('switch', { name: /rate limiting/i })).toBeEnabled();
}, 20_000);

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['network:read', 'config:read', 'device:update'] }) });
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items: [BASE], total: 1 } } as never);
  const note = 'Your access lets you view this page, but not change anything on it.';
  try {
    renderWithProviders(<WifiNetworksPage />);
    await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
    for (const name of [/Disable/, /Edit/, /Delete/]) {
      expect(await screen.findByRole('menuitem', { name })).toHaveAttribute('data-disabled');
    }
    expect(screen.getByText(note)).toBeInTheDocument();
    await user.click(screen.getByRole('menuitem', { name: /View details/ }));
    expect(await screen.findByRole('button', { name: 'Disable' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Edit' })).toBeDisabled();
    expect(screen.getByText(note)).toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});
