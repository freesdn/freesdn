// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The device list uses the words of its own status filter, and its row menu holds nothing that is always off. */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { makeDevice, makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import DevicesPage from '../DevicesPage';

const oldAdapter = api.defaults.adapter;
const statuses = ['degraded', 'adoption_failed', 'adopting', 'provisioning'];
let items: unknown[];

beforeEach(() => {
  items = statuses.map((status) => makeDevice({ name: `is-${status}`, status } as never));
  const stats = { total_devices: 1, online_devices: 1, offline_devices: 0, by_status: { online: 1 } };
  api.defaults.adapter = async (config) => {
    const data = /\/stats/.test(String(config.url)) ? stats : { items, total: items.length };
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const openList = () => renderWithProviders(<DevicesPage />, { initialPath: '/devices/list', routePath: '/devices/:tab?' });

it('names the states as the filter does', async () => {
  openList();
  await screen.findByText('is-degraded');
  for (const word of ['Degraded', 'Adoption failed', 'Adopting', 'Provisioning']) {
    expect(screen.getAllByText(word).length).toBeGreaterThan(0);
  }
  for (const word of ['Warning', 'Error', 'Syncing']) expect(screen.queryByText(word)).not.toBeInTheDocument();
}, 15_000);

it('asks for attention only when something is offline', async () => {
  items = [makeDevice({ name: 'is-online', status: 'online' } as never)];
  renderWithProviders(<DevicesPage />, { initialPath: '/devices', routePath: '/devices/:tab?' });
  await screen.findByText('Awaiting adoption');
  await waitFor(() => expect(screen.getByText('100% availability')).toBeInTheDocument());
  expect(screen.queryByText('Needs attention')).not.toBeInTheDocument();
});

it('offers no row action that is always off', async () => {
  const user = userEvent.setup();
  openList();
  await user.click(await screen.findByRole('button', { name: 'Actions for is-degraded' }));
  const names = (await screen.findAllByRole('menuitem')).map((i) => i.textContent?.trim());
  expect(names).toEqual(['View details', 'Reboot']);
});

it('reloads the counts together with the list on Refresh', async () => {
  const user = userEvent.setup();
  const reads: string[] = [];
  const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = (config: InternalAxiosRequestConfig) => {
    reads.push(String(config.url));
    return answer(config);
  };
  openList();
  await screen.findByText('is-degraded');
  reads.length = 0;
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  await waitFor(() => expect(reads.some((url) => /\/stats/.test(url))).toBe(true));
  expect(reads.some((url) => /\/devices\/?$/.test(url))).toBe(true);
}, 15_000);

it('offers an account only what the server takes from it', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  items = [makeDevice({ name: 'is-online', status: 'online' } as never)];
  const note = 'Your access lets you view this page, but not change anything on it.';
  try {
    useAuthStore.setState({ user: makeUser({ role: 'viewer', is_org_admin: false, permissions: ['device:read'] }) });
    openList();
    await user.click(await screen.findByRole('button', { name: 'Actions for is-online' }));
    expect(await screen.findByRole('menuitem', { name: 'Reboot' })).toHaveAttribute('data-disabled');
    expect(screen.getByRole('menuitem', { name: 'View details' })).not.toHaveAttribute('data-disabled');
    await user.keyboard('{Escape}');
    expect(await screen.findByText(note)).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: /select all/i }));
    expect(await screen.findByRole('button', { name: 'Reboot' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Export' })).toBeEnabled();
    // An operator restarts a device and does not delete one.
    act(() => useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['device:read', 'device:update', 'device:reboot'] }) }));
    expect(screen.getByRole('button', { name: 'Reboot' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
    expect(screen.queryByText(note)).not.toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
}, 15_000);

it('leaves the restart of a firewall to an administrator, and says so', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  const firewall = { external_id: 'gateway:c1', controller_id: 'c1', manufacturer: 'OPNsense', status: 'online' };
  items = [makeDevice({ name: 'fw-01', ...firewall } as never)];
  try {
    useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['device:read', 'device:reboot'] }) });
    openList();
    await user.click(await screen.findByRole('button', { name: 'Actions for fw-01' }));
    expect(await screen.findByRole('menuitem', { name: 'Reboot' })).toHaveAttribute('data-disabled');
    expect(screen.getByText('Needs an administrator')).toBeInTheDocument();
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('checkbox', { name: /select all/i }));
    expect(await screen.findByRole('button', { name: 'Reboot' })).toBeDisabled();
    act(() => useAuthStore.setState({ user: makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['device:*'] }) }));
    expect(screen.getByRole('button', { name: 'Reboot' })).toBeEnabled();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
}, 15_000);
