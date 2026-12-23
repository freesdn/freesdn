// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN stores whether a PBX is enabled and nothing about whether it answers. Until 2026-12-21 the PBX pages turned
 * that into "Online", "100% reachable", "Offline / error" and "Connected", for a PBX nobody had ever reached.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import PBXPage from '../PBXPage';
import { fakeApi } from './fakeApi';

const systems = [
  { id: 'p1', name: 'Head office PBX', pbx_type: 'freepbx', ip_address: '192.0.2.60', api_port: 443, sip_port: 5060, is_active: true, last_seen: null },
  { id: 'p2', name: 'Old PBX', pbx_type: 'freepbx', ip_address: '192.0.2.61', api_port: 443, sip_port: 5060, is_active: false, last_seen: null },
];
fakeApi(({ path }) => (path === '/voip/pbx' ? { items: systems, total: 2 } : undefined));
beforeEach(() => sessionStorage.clear());

const row = async (name: string) => (await screen.findAllByText(name)).map((el) => el.closest('tr')).find(Boolean)!;

it('the PBX list says enabled or disabled, and filters on it', async () => {
  renderWithProviders(<PBXPage />, { initialPath: '/voip/pbx' });
  expect(within(await row('Head office PBX')).getByText('Enabled')).toBeInTheDocument();
  expect(within(await row('Old PBX')).getByText('Disabled')).toBeInTheDocument();
  for (const claim of [/online/i, /reachable/i, /offline/i, 'Needs attention', 'Unknown']) {
    expect(screen.queryByText(claim)).not.toBeInTheDocument();
  }
  fireEvent.keyDown(screen.getByRole('combobox', { name: /status/i }), { key: 'ArrowDown' });
  fireEvent.click(await screen.findByRole('option', { name: 'Disabled' }));
  await waitFor(() => expect(screen.queryByText('Head office PBX')).not.toBeInTheDocument());
  expect(await row('Old PBX')).toBeInTheDocument();
});
