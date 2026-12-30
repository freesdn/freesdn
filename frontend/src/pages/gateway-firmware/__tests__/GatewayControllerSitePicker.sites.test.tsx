// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The site list of every gateway tool and of the pending changes comes from the header's read of the sites. When that
 * read failed, or still ran, the field stood empty and its list said "No sites available.".
 */
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { everySite } from '@/lib/api/everyRow';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { GatewayControllerSitePicker } from '../GatewayControllerSitePicker';

vi.mock('@/lib/api/everyRow', async () => ({ ...(await vi.importActual<object>('@/lib/api/everyRow')), everySite: vi.fn() }));

const picker = () => renderWithProviders(
  <GatewayControllerSitePicker
    controllers={[{ id: 'c1', name: 'OC300' }]} controllerId="c1" onControllerChange={() => {}} siteId="s1" onSiteChange={() => {}}
  />,
);
/** The read of the header (SiteSelector), which stands beside every page. */
const headerRead = (client: ReturnType<typeof picker>['queryClient'], queryFn: () => Promise<unknown>) =>
  client.fetchQuery({ queryKey: ['sites', 'selector'], queryFn, retry: false }).catch(() => undefined);

beforeEach(() => useSiteStore.setState({ sites: [], selectedSiteId: null }));
afterEach(() => { cleanup(); vi.clearAllMocks(); });

it('says why there are no sites to choose, with a retry', async () => {
  const user = userEvent.setup();
  const { queryClient } = picker();
  expect(everySite).not.toHaveBeenCalled();
  await headerRead(queryClient, () => Promise.reject(new Error('Sites are out')));
  expect(await screen.findByText('Sites are out')).toBeInTheDocument();
  await user.click(screen.getByRole('combobox', { name: 'Site' }));
  expect(screen.queryByText('No sites available.')).toBeNull();
  await user.keyboard('{Escape}');
  vi.mocked(everySite).mockResolvedValue({ items: [], total: 0 } as never);
  await user.click(screen.getByRole('button', { name: 'Retry' }));
  await waitFor(() => expect(everySite).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(screen.queryByText('Sites are out')).toBeNull());
});

it('says that the sites are loading, and "none" only once they were read', async () => {
  const user = userEvent.setup();
  const { queryClient } = picker();
  let answer: (sites: unknown) => void = () => {};
  const read = headerRead(queryClient, () => new Promise((resolve) => { answer = resolve; }));
  await user.click(screen.getByRole('combobox', { name: 'Site' }));
  expect(await screen.findByText('Loading…')).toBeInTheDocument();
  expect(screen.queryByText('No sites available.')).toBeNull();
  answer({ items: [], total: 0 });
  await read;
  expect(await screen.findByText('No sites available.')).toBeInTheDocument();
});
