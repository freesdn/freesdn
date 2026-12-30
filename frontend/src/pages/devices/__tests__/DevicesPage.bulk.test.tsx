// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the device list asks before a change of several devices, and what it says after it. The removal named no device,
 * though ticked ones can be on another page of the list; a removal that failed for all of them still promised that
 * devices "come back on the next sync"; and Reboot was offered for a device without a controller, which the server
 * always refuses (devices.py, reboot_device), and left out silent ones without a word.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { ToastProvider } from '@/components/ui/toast';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeDevice, makeUser } from '@/test-utils/factories';
import DevicesPage from '../DevicesPage';

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let items: ReturnType<typeof makeDevice>[];
let writes: string[];
let refused: (url: string) => boolean;

beforeEach(() => {
  writes = [];
  refused = () => false;
  items = ['sw-1', 'sw-2', 'sw-3'].map((name) => makeDevice({ id: name, name, status: 'online' } as never));
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    const url = String(config.url);
    if (config.method === 'get') return make(/\/stats/.test(url) ? { total_devices: 3, online_devices: 3, offline_devices: 0, by_status: {} } : { items, total: items.length });
    writes.push(`${config.method} ${url.replace(/\?.*/, '')}`);
    if (refused(url)) throw new AxiosError('refused', 'ERR_BAD_REQUEST', config, null, make({ detail: 'It is in use.' }, 409));
    return make({ success: true });
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  act(() => useAuthStore.setState({ user: oldUser }));
});

async function choose(names: string[]) {
  const user = userEvent.setup();
  renderWithProviders(<ToastProvider><DevicesPage /></ToastProvider>, { initialPath: '/devices/list', routePath: '/devices/:tab?' });
  for (const name of names) await user.click(await screen.findByRole('checkbox', { name: new RegExp(name) }));
  return user;
}
const press = async (user: ReturnType<typeof userEvent.setup>, name: string) => {
  const buttons = screen.getAllByRole('button', { name });
  await user.click(buttons[buttons.length - 1]);
};

it('names the devices it is about to remove', async () => {
  const user = await choose(['sw-1', 'sw-3']);
  await press(user, 'Delete');
  const dialog = await screen.findByRole('alertdialog', { name: 'Remove 2 devices?' });
  expect(within(dialog).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['sw-1', 'sw-3']);
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  expect(writes).toEqual([]);
}, 20_000);

it('says what was removed, what was not, and why', async () => {
  refused = (url) => url.endsWith('/sw-1');
  const user = await choose(['sw-1', 'sw-3']);
  await press(user, 'Delete');
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }));
  const alert = (await screen.findByText('1 of 2 devices could not be removed')).closest('[role="alert"]')!;
  expect(alert).toHaveTextContent('sw-1: It is in use.');
  expect(alert).toHaveTextContent('come back on the next sync');
  expect(writes).toEqual(['delete /devices/sw-1', 'delete /devices/sw-3']);
}, 20_000);

it('promises nothing about a sync when no device was removed', async () => {
  refused = () => true;
  const user = await choose(['sw-1', 'sw-3']);
  await press(user, 'Delete');
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }));
  const alert = (await screen.findByText('2 of 2 devices could not be removed')).closest('[role="alert"]')!;
  expect(alert).toHaveTextContent('sw-1, sw-3: It is in use.');
  expect(alert).not.toHaveTextContent('next sync');
}, 20_000);

it('reboots only what can be rebooted, and says how many it leaves out', async () => {
  items[1] = makeDevice({ id: 'sw-2', name: 'sw-2', status: 'offline' } as never);
  items[2] = makeDevice({ id: 'sw-3', name: 'sw-3', status: 'online', controller_id: null } as never);
  const user = await choose(['sw-1', 'sw-2', 'sw-3']);
  await press(user, 'Reboot');
  const dialog = await screen.findByRole('alertdialog');
  expect(within(dialog).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['sw-1']);
  expect(dialog).toHaveTextContent('2 selected devices are left out');
  await user.click(within(dialog).getByRole('button', { name: 'Reboot' }));
  expect(await screen.findByText('Reboot initiated')).toBeInTheDocument();
  expect(writes).toEqual(['post /devices/sw-1/reboot']);
}, 20_000);

it('does not offer the reboot of a device without a controller, and says why', async () => {
  items = [makeDevice({ id: 'cam', name: 'cam', status: 'online', controller_id: null } as never)];
  const user = await choose([]);
  await user.click(await screen.findByRole('button', { name: 'Actions for cam' }));
  expect(await screen.findByRole('menuitem', { name: 'Reboot' })).toHaveAttribute('data-disabled');
  expect(screen.getByText('Only a device on a controller can be rebooted here')).toBeInTheDocument();
}, 20_000);

it('says why a bulk action is off for some of the chosen devices', async () => {
  items = [
    makeDevice({ id: 'sw-1', name: 'sw-1', status: 'online' } as never),
    makeDevice({ id: 'fw-1', name: 'fw-1', status: 'online', manufacturer: 'OPNsense' } as never),
  ];
  act(() => useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['device:read', 'device:reboot'] }) }));
  const note = 'Your access does not cover every selected device.';
  const user = await choose(['sw-1']);
  expect(screen.queryByText(note)).not.toBeInTheDocument();
  await user.click(screen.getByRole('checkbox', { name: /fw-1/ }));
  expect(await screen.findByText(note)).toBeInTheDocument();
}, 20_000);
