// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Walk of 2026-12-29. "Refresh" on the recorder list read the list and left the counts above it as they were, up to
 * half a minute behind, and every recorder's menu was called "More actions".
 */
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import NVRListPage from '../NVRListPage';
import { signIn, stubApi } from './camerasApiStub';

const nvr = (id: string, name: string) => ({ id, name, status: 'online', vendor: 'hikvision', ip_address: '198.51.100.40', port: 443, site_id: 's1' });
let stub: ReturnType<typeof stubApi>;
beforeEach(() => {
  localStorage.clear();
  signIn();
  stub = stubApi({
    '/cameras/nvrs/': { items: [nvr('n1', 'Main NVR'), nvr('n2', 'Yard NVR')], total: 2 },
    '/cameras/nvrs/stats': { total: 2, online: 2, offline: 0, error: 0 },
  });
});
const asked = (url: string) => stub.sent.filter((s) => s.url === url).length;

it('Refresh reads the counts again with the list', async () => {
  renderWithProviders(<NVRListPage />, { initialPath: '/cameras/nvrs' });
  await screen.findByText('Yard NVR');
  const [list, counts] = [asked('/cameras/nvrs/'), asked('/cameras/nvrs/stats')];
  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  await waitFor(() => expect(asked('/cameras/nvrs/')).toBeGreaterThan(list));
  expect(asked('/cameras/nvrs/stats')).toBeGreaterThan(counts);
});

it('names the recorder on its menu, on the cards and in the table', async () => {
  renderWithProviders(<NVRListPage />, { initialPath: '/cameras/nvrs' });
  expect(await screen.findByRole('button', { name: 'Actions for Yard NVR' })).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Table view' }));
  expect(await screen.findByRole('table')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Actions for Yard NVR' })).toBeInTheDocument();
});
