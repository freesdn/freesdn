// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Recorders ticked in the table: "Clear selection" hid the bar and left the ticks, so the next tick brought the old
 * rows back into Delete; and the selection stayed for the tiles, where nothing shows it.
 */
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import NVRListPage from '../NVRListPage';
import { signIn, stubApi } from './camerasApiStub';

const nvr = (n: number, name: string) => ({ id: `22222222-0000-4000-8000-00000000000${n}`, name, status: 'online', vendor: 'hikvision', ip_address: `198.51.100.${n}`, channel_count: 4 });
beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  signIn();
  stubApi({
    '/cameras/nvrs/': { items: [nvr(1, 'Main NVR'), nvr(2, 'Yard NVR')], total: 2 },
    '/cameras/nvrs/stats': { total: 2, online: 2, offline: 0, error: 0 },
    '/cameras': { items: [], total: 0 },
  });
});

const box = (name: RegExp) => screen.findByRole('checkbox', { name });

it('"Clear selection" takes the ticks, and the tiles hold no selection', async () => {
  renderWithProviders(<NVRListPage />, { initialPath: '/cameras/nvrs', routePath: '/cameras/nvrs' });
  await screen.findAllByText('Main NVR');
  fireEvent.click(screen.getByRole('button', { name: 'Table view' }));
  fireEvent.click(await box(/Main NVR/));
  fireEvent.click(await screen.findByRole('button', { name: 'Clear selection' }));
  await waitFor(async () => expect(await box(/Main NVR/)).not.toBeChecked());
  fireEvent.click(await box(/Yard NVR/));
  expect(await screen.findByText(/1 selected/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Grid view' }));
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Clear selection' })).toBeNull());
});
