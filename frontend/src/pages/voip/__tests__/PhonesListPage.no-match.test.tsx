// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A filter that matches no phone says so and offers to clear it. Until 2026-12-08 a lifecycle, vendor or status filter
 * with no search fell through to "No phones found" with Add phone and Discover devices, as if there were none, and the
 * grid view showed nothing at all. (A search was already answered by the table's own no-match state.) The PBX and call
 * log lists got the same fix. Real page and Axios client; only the network answers are controlled.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import PhonesListPage from '../PhonesListPage';

const PHONE = {
  id: '11111111-1111-4111-8111-111111111111', name: 'Front desk', vendor: 'grandstream', model: 'GXP2170',
  mac_address: '02:0b:82:00:00:11', status: 'online', lifecycle_state: 'managed', sip_registered: true,
};
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  localStorage.clear();
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown): AxiosResponse => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (path === '/voip/phones') {
      const items = config.params?.lifecycle_state ? [] : [PHONE];
      return reply({ items, total: items.length });
    }
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

function renderFiltered() {
  renderWithProviders(<PhonesListPage />, {
    initialPath: '/voip/phones?lifecycle=decommissioned',
    routePath: '/voip/phones',
  });
}

it('a filter that matches nothing says no results, not that there are no phones', async () => {
  renderFiltered();
  expect(await screen.findByText('No results found')).toBeInTheDocument();
  expect(screen.queryByText('No phones found')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Discover devices/i })).not.toBeInTheDocument();
  // No search text: the button clears filters and says so.
  fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' }).pop()!);
  expect(await screen.findByText('Front desk')).toBeInTheDocument();
});

it('the grid view shows the same state instead of nothing', async () => {
  renderFiltered();
  fireEvent.click(await screen.findByRole('button', { pressed: false, name: /grid/i }));
  expect(await screen.findByText('No results found')).toBeInTheDocument();
});
