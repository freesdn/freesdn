// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A device with a warning answers: the server stores it as degraded, never as offline, and restarts it like any other.
 * The health overview names every state, so its rows add up to the total beside them.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { makeDevice } from '@/test-utils/factories';
import DevicesPage from '../DevicesPage';

const oldAdapter = api.defaults.adapter;
let rebooted: string[];

beforeEach(() => {
  rebooted = [];
  const items = ['online', 'degraded', 'offline'].map((status) => makeDevice({ id: `id-${status}`, name: `is-${status}`, status } as never));
  const stats = {
    total_devices: 9, online_devices: 3, offline_devices: 1,
    by_status: { online: 3, offline: 1, degraded: 1, unknown: 2, adoption_failed: 2 },
  };
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const id = /\/devices\/([^/]+)\/reboot/.exec(url)?.[1];
    if (id) rebooted.push(id);
    const data = id ? { success: true } : /\/stats/.test(url) ? stats : { items, total: items.length };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('restarts a device with a warning, and none that is offline', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DevicesPage />, { initialPath: '/devices/list', routePath: '/devices/:tab?' });
  await user.click(await screen.findByRole('button', { name: 'Actions for is-degraded' }));
  expect(await screen.findByRole('menuitem', { name: 'Reboot' })).not.toHaveAttribute('data-disabled');
  await user.keyboard('{Escape}');
  await user.click(await screen.findByRole('checkbox', { name: /select all/i }));
  await user.click(await screen.findByRole('button', { name: 'Reboot' }));
  const dialog = await screen.findByRole('alertdialog');
  expect(within(dialog).getByText('is-degraded')).toBeInTheDocument();
  expect(within(dialog).queryByText('is-offline')).toBeNull();
  expect(dialog).not.toHaveTextContent('online device');
  await user.click(within(dialog).getByRole('button', { name: 'Reboot' }));
  await waitFor(() => expect(rebooted.sort()).toEqual(['id-degraded', 'id-online']));
}, 20_000);

it('names the devices of every state in the overview', async () => {
  renderWithProviders(<DevicesPage />, { initialPath: '/devices', routePath: '/devices/:tab?' });
  const card = (await screen.findByText('Health overview')).closest('.rounded-lg, [class*="card"]') as HTMLElement;
  await waitFor(() => expect(card).toHaveTextContent('/ 9'));
  expect(within(card).getByText('Unknown')).toBeInTheDocument();
  expect(within(card).getByText('Adoption failed')).toBeInTheDocument();
}, 20_000);
