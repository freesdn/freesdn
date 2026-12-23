// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The site selector works without a mouse: type and Enter, or the arrow keys, choose a site. */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { sitesApiV2 } from '@/lib/api/sites';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { SiteSelector } from '../SiteSelector';

const site = (id: string, name: string, online: number) => ({
  id, name, site_type: 'campus', city: null, country: null, device_count: 5, online_device_count: online,
});
vi.mock('@/lib/api/sites', () => ({
  sitesApiV2: {
    list: vi.fn(async () => ({ data: { items: [site('s-1', 'Branch', 5), site('s-2', 'HQ Campus', 3)], total: 2 } })),
  },
}));

beforeEach(() => {
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  useSiteStore.setState({ selectedSiteId: null });
});

const openIt = async () => {
  const user = userEvent.setup();
  renderWithProviders(<SiteSelector />);
  const trigger = screen.getByRole('button', { name: 'Site selector' });
  trigger.focus();
  await user.keyboard('{Enter}');
  await screen.findByText('HQ Campus');
  await waitFor(() => expect(document.activeElement?.tagName).toBe('INPUT'));
  return user;
};

it('chooses the site that was typed', async () => {
  const user = await openIt();
  await user.keyboard('hq{Enter}');
  await waitFor(() => expect(useSiteStore.getState().selectedSiteId).toBe('s-2'));
  expect(screen.queryByText('Branch')).not.toBeInTheDocument();
});

it('chooses with the arrow keys', async () => {
  const user = await openIt();
  // "All sites" is the first row.
  await user.keyboard('{ArrowDown}{Enter}');
  await waitFor(() => expect(useSiteStore.getState().selectedSiteId).toBe('s-1'));
});

it('says that the sites could not be read, not that there are none', async () => {
  vi.mocked(sitesApiV2.list).mockRejectedValueOnce(new Error('down'));
  const user = userEvent.setup();
  renderWithProviders(<SiteSelector />);
  await user.click(screen.getByRole('button', { name: 'Site selector' }));
  await user.click(await screen.findByRole('button', { name: 'Try again' }));
  expect(await screen.findByText('HQ Campus')).toBeInTheDocument();
  expect(screen.queryByText('No sites created yet')).not.toBeInTheDocument();
});

it('says "not online" for the devices that are not counted as online', async () => {
  await openIt();
  expect(screen.getByText(/2 not online/)).toBeInTheDocument();
});

it('names the devices nobody has asked yet apart, and they do not colour the site', async () => {
  vi.mocked(sitesApiV2.list).mockResolvedValueOnce({
    data: { items: [site('s-1', 'Branch', 5), { ...site('s-2', 'HQ Campus', 3), unknown_device_count: 2 }], total: 2 },
  } as never);
  await openIt();
  const row = screen.getByRole('option', { name: /HQ Campus/ });
  expect(row).toHaveTextContent('5 devices · 2 unknown');
  expect(row).not.toHaveTextContent('not online');
  expect(row.querySelector('.bg-success')).not.toBeNull();
});
