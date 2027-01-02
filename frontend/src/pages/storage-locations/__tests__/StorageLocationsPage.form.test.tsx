// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the storage locations page sends and says:
 * - a TrueNAS location could not be set up: the shown default of a field was never put in the form (the backup then
 *   failed for want of a path) and the appliance had to be typed as an internal ID;
 * - deleting a location did not say that schedules use it, though they lose their destination with it;
 * - a local path the server refuses for backups read "Connected";
 * - a viewer could fill in forms the server refuses.
 * Real page, Axios client and store; only the network answers are controlled.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError } from 'axios';
import { cleanup, configure, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import StorageLocationsPage from '../StorageLocationsPage';

// Whole forms are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

configure({ asyncUtilTimeout: 10_000 });
const initialAuth = useAuthStore.getState();
const originalAdapter = api.defaults.adapter;
const requests: InternalAxiosRequestConfig[] = [];
let locations: Record<string, unknown>[] = [];
let schedules: Record<string, unknown>[] | 'fail' = [];
let deleteRefused = '';
let listDown = false;
const NAS = '5a5a5a5a-1111-4111-8111-111111111111';
const LOC = '33333333-3333-4333-8333-333333333333';
const types = [
  { id: 'local', name: 'Local filesystem', description: '', icon: '', fields: [{ name: 'path', type: 'text', label: 'Backup path', required: true, default: '/data/backups' }] },
  { id: 'truenas', name: 'TrueNAS (managed appliance)', description: '', icon: '', fields: [
    { name: 'controller_id', type: 'controller', controller_type: 'truenas', label: 'TrueNAS Appliance', required: true, placeholder: 'Select a managed TrueNAS' },
    { name: 'dataset_path', type: 'text', label: 'Dataset Path', required: true, default: '/mnt/tank/freesdn-backups' },
  ] },
  { id: 'sftp', name: 'SFTP', description: '', icon: '', fields: [
    { name: 'host', type: 'text', label: 'Host', required: true }, { name: 'port', type: 'number', label: 'Port', required: false },
    { name: 'password', type: 'password', label: 'Password', required: false },
  ] },
  { id: 'ftp', name: 'FTP', description: '', icon: '', fields: [
    { name: 'host', type: 'text', label: 'Host', required: true },
    { name: 'use_tls', type: 'boolean', label: 'TLS required', required: true, default: 'true' },
  ] },
  { id: 'google_drive', name: 'Google Drive', description: '', icon: '', fields: [
    { name: 'credentials_json', type: 'textarea', label: 'Service Account JSON', required: false },
  ] },
];
const user = (over: Partial<User> = {}) => ({ id: 'u', organization_id: 'o', role: 'org_admin', is_active: true, is_superuser: false,
  is_org_admin: true, mfa_enabled: false, permissions: [], roles: ['org_admin'], username: 'owned', ...over }) as unknown as User;
const location = (over: Record<string, unknown> = {}) => ({ id: LOC, name: 'Office NAS', description: null, storage_type: 'local', is_active: true,
  is_default: false, last_test_at: null, last_test_status: null, last_test_message: null, created_at: '2026-09-01T00:00:00Z', updated_at: null, ...over });

beforeEach(() => {
  requests.length = 0; locations = [location()]; schedules = []; deleteRefused = ''; listDown = false;
  localStorage.clear();
  sessionStorage.clear();
  useAuthStore.setState({ user: user(), isAuthenticated: true, _isHydrated: true, _isAuthInitialized: true, isLoading: false, mfaPending: false, mfaToken: null, error: null });
  api.defaults.adapter = async (config) => {
    requests.push(config);
    const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} } as AxiosResponse);
    const path = (config.url ?? '').split('?')[0];
    if (config.method === 'get' && path === '/backups/storage-locations') {
      if (listDown) throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, reply(503, { error: { code: 503, message: 'The database is busy' } }));
      return reply(200, locations);
    }
    if (path === '/backups/storage-locations/types/supported') return reply(200, { types });
    if (path === '/backups/schedules') {
      if (schedules === 'fail') throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, reply(502, {}));
      return reply(200, schedules);
    }
    if (path === '/controllers/') return reply(200, { items: [{ id: NAS, name: 'Basement NAS', controller_type: 'truenas' }], total: 1 });
    if (config.method === 'post' && path === '/backups/storage-locations') return reply(201, location());
    if ((config.method === 'put' || config.method === 'patch') && path === `/backups/storage-locations/${LOC}`) return reply(200, location());
    if (config.method === 'delete' && path === `/backups/storage-locations/${LOC}`) {
      if (!deleteRefused) return reply(204, '');
      throw new AxiosError('refused', 'ERR_BAD_REQUEST', config, null, reply(409, { error: { code: 409, type: 'conflict', message: deleteRefused } }));
    }
    throw new Error(`Unexpected request ${config.method} ${config.url}`);
  };
});
afterEach(() => {
  cleanup(); api.defaults.adapter = originalAdapter; useAuthStore.setState(initialAuth);
});
const mount = () => renderWithProviders(<StorageLocationsPage />);
const created = () => requests.filter((c) => c.method === 'post').map((c) => JSON.parse(c.data as string));
async function menu(name = 'Office NAS') {
  const card = (await screen.findByRole('heading', { name })).closest('.bg-card')!;
  fireEvent.pointerDown(card.querySelector('button[aria-haspopup="menu"]')!, { button: 0, ctrlKey: false, pointerType: 'mouse' });
  return screen.findByRole('menu');
}

it('sets up a TrueNAS location: the appliance is picked by name and the shown default is sent', async () => {
  const u = userEvent.setup();
  mount();
  await u.click(await screen.findByRole('button', { name: 'Add storage location' }));
  const dialog = await screen.findByRole('dialog');
  await u.type(within(dialog).getByLabelText(/^Name/), 'Basement');
  await u.click(within(dialog).getByRole('combobox', { name: /Storage type/ }));
  await u.click(await screen.findByRole('option', { name: /TrueNAS/ }));
  expect(await within(dialog).findByLabelText(/Dataset path/)).toHaveValue('/mnt/tank/freesdn-backups');

  // Without the appliance the form says so instead of creating a location that fails at the first backup.
  await u.click(within(dialog).getByRole('button', { name: 'Create' }));
  expect(await within(dialog).findByText('TrueNAS is required')).toBeInTheDocument();
  expect(created()).toEqual([]);

  await u.click(within(dialog).getByRole('combobox', { name: /^TrueNAS/ }));
  await u.click(await screen.findByRole('option', { name: 'Basement NAS' }));
  await u.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(created()).toHaveLength(1));
  expect(created()[0]).toMatchObject({ storage_type: 'truenas', config: { controller_id: NAS, dataset_path: '/mnt/tank/freesdn-backups' } });
});

it('does not send an optional field that was typed and emptied', async () => {
  const u = userEvent.setup();
  mount();
  await u.click(await screen.findByRole('button', { name: 'Add storage location' }));
  const dialog = await screen.findByRole('dialog');
  await u.type(within(dialog).getByLabelText(/^Name/), 'Offsite');
  await u.click(within(dialog).getByRole('combobox', { name: /Storage type/ }));
  await u.click(await screen.findByRole('option', { name: /SFTP/ }));
  await u.type(await within(dialog).findByLabelText(/^Host/), 'backup.example.test');
  for (const label of [/^Port/, /^Password/]) {
    await u.type(within(dialog).getByLabelText(label), '22');
    await u.clear(within(dialog).getByLabelText(label));
  }
  await u.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(created()).toHaveLength(1));
  expect(created()[0].config).toEqual({ host: 'backup.example.test' });
  expect(created()[0]).not.toHaveProperty('credentials');
});

it('names the line of a damaged Google key file, repeats nothing of it and sends nothing', async () => {
  const u = userEvent.setup();
  mount();
  await u.click(await screen.findByRole('button', { name: 'Add storage location' }));
  const dialog = await screen.findByRole('dialog');
  await u.type(within(dialog).getByLabelText(/^Name/), 'Drive');
  await u.click(within(dialog).getByRole('combobox', { name: /Storage type/ }));
  await u.click(await screen.findByRole('option', { name: /Google Drive/ }));
  const box = dialog.querySelector('textarea')!;
  const whole = '{\n  "type": "service_account",\n  "private_key": "not-a-real-key",\n  "client_email": "backup@example.test"\n}';
  fireEvent.change(box, { target: { value: whole.slice(0, -4) } });
  await u.click(within(dialog).getByRole('button', { name: 'Create' }));
  const message = await within(dialog).findByText(/^Line 4, character \d+: /);
  expect(message).not.toHaveTextContent('not-a-real-key');
  expect(created()).toEqual([]);

  fireEvent.change(box, { target: { value: whole } });
  await u.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(created()).toHaveLength(1));
  expect(created()[0]).toMatchObject({ storage_type: 'google_drive', config: { credentials_json: whole } });
});

it('saves an edit that leaves the connection settings alone', async () => {
  const u = userEvent.setup();
  mount();
  fireEvent.click(within(await menu()).getByRole('menuitem', { name: 'Edit' }));
  const dialog = await screen.findByRole('dialog');
  const name = within(dialog).getByLabelText('Name');
  await u.clear(name);
  await u.type(name, 'Attic NAS');
  await u.click(within(dialog).getByRole('button', { name: 'Save changes' }));
  await waitFor(() => expect(requests.filter((c) => c.method === 'put' || c.method === 'patch')).toHaveLength(1));
  const sent = JSON.parse(requests.find((c) => c.method === 'put' || c.method === 'patch')!.data as string);
  expect(sent.name).toBe('Attic NAS');
  // Blank means "keep what is stored", so nothing is sent for it.
  expect(sent).not.toHaveProperty('config');
  expect(sent).not.toHaveProperty('credentials');
});

it('says that a new address needs the login again, until one is typed', async () => {
  locations = [location({ storage_type: 'sftp' })];
  const u = userEvent.setup();
  mount();
  fireEvent.click(within(await menu()).getByRole('menuitem', { name: 'Edit' }));
  const dialog = await screen.findByRole('dialog');
  const host = await within(dialog).findByLabelText(/^Host/);
  expect(dialog).not.toHaveTextContent('needs the password or access keys again');
  await u.type(host, 'new.example.test');
  expect(within(dialog).getByText(/A new address or port needs the password or access keys again/)).toBeInTheDocument();
  await u.type(within(dialog).getByLabelText(/^Password/), 'x');
  expect(dialog).not.toHaveTextContent('needs the password or access keys again');
});

it('names the schedules that lose their destination with the location', async () => {
  schedules = [
    { id: 's1', name: 'Nightly core', storage_location_id: LOC }, { id: 's2', name: 'Weekly all', storage_location_id: LOC },
    { id: 's3', name: 'Elsewhere', storage_location_id: 'other' },
  ];
  mount();
  fireEvent.click(within(await menu()).getByRole('menuitem', { name: 'Delete' }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText(/2 schedules use this location: Nightly core, Weekly all/)).toBeInTheDocument();
  expect(dialog).not.toHaveTextContent('Elsewhere');
  // The delete would take their destination away, so it is not offered.
  expect(dialog).toHaveTextContent('This includes schedules that are turned off.');
  expect(within(dialog).getByRole('button', { name: 'Delete' })).toBeDisabled();
});

it('deletes a location no schedule uses, and shows why the server refuses one', async () => {
  schedules = [{ id: 's3', name: 'Elsewhere', storage_location_id: 'other' }];
  const why = 'Backup schedules still use this storage location: Nightly core.';
  deleteRefused = why; // a schedule made since the check
  mount();
  fireEvent.click(within(await menu()).getByRole('menuitem', { name: 'Delete' }));
  const dialog = await screen.findByRole('dialog');
  await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Delete' })).toBeEnabled());
  fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
  expect(await screen.findByText(why)).toBeInTheDocument();
  expect(screen.getByRole('dialog')).toBeInTheDocument();
});

it('says so when it cannot tell whether schedules use the location', async () => {
  schedules = 'fail';
  mount();
  fireEvent.click(within(await menu()).getByRole('menuitem', { name: 'Delete' }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText(/could not check whether schedules use/i)).toBeInTheDocument();
  expect(within(dialog).getByRole('button', { name: 'Delete' })).toBeEnabled(); // the server decides
});

it('marks a path the server refuses for backups, and does not call it connected', async () => {
  locations = [location({ local_path_review_required: true, last_test_status: 'success', last_test_at: '2026-09-02T00:00:00Z' })];
  mount();
  expect(await screen.findByText(/outside the folders this server allows for backups/)).toBeInTheDocument();
  expect(screen.queryByText('Connected')).not.toBeInTheDocument();
});

it('offers a viewer no change the server refuses, and says who can make it', async () => {
  useAuthStore.setState({ user: user({ role: 'viewer', is_org_admin: false, roles: ['viewer'] }) });
  mount();
  expect(await screen.findByRole('button', { name: 'Add storage location' })).toBeDisabled();
  expect(screen.getByText(/organization administrator can change storage locations/)).toBeInTheDocument();
  const items = await menu();
  for (const name of ['Edit', 'Delete']) expect(within(items).getByRole('menuitem', { name })).toHaveAttribute('aria-disabled', 'true');
});

it('says why the last test of a location failed, and nothing of it after one that went well', async () => {
  locations = [
    location({ last_test_at: '2026-12-22T00:00:00Z', last_test_status: 'failed', last_test_message: 'Permission denied: /mnt/tank' }),
    location({ id: 'loc-2', name: 'Vault', last_test_at: '2026-12-22T00:00:00Z', last_test_status: 'success', last_test_message: 'Written and read back' }),
  ];
  mount();
  expect(await screen.findByText('The last test failed: Permission denied: /mnt/tank')).toBeInTheDocument();
  expect(screen.queryByText(/Written and read back/)).toBeNull();
});

it('a type filter that matches nothing does not say that no location is set up', async () => {
  const u = userEvent.setup();
  mount();
  await screen.findByRole('heading', { name: 'Office NAS' });
  await u.click(screen.getByRole('combobox', { name: 'Type' }));
  await u.click(await screen.findByRole('option', { name: 'SFTP' }));
  await waitFor(() => expect(screen.queryByRole('heading', { name: 'Office NAS' })).not.toBeInTheDocument());
  expect(screen.queryByText('No storage locations configured')).not.toBeInTheDocument();
  await u.click(screen.getByRole('button', { name: 'Clear filters' }));
  expect(await screen.findByRole('heading', { name: 'Office NAS' })).toBeInTheDocument();
});

it('a list that could not be read says why, and is not an empty one', async () => {
  listDown = true;
  mount();
  expect(await screen.findByText(/The database is busy/)).toBeInTheDocument();
  expect(screen.queryByRole('heading', { name: 'Supported storage backends' })).not.toBeInTheDocument();
});

it('an edit does not show a stored yes/no setting as switched off: it says that it is kept', async () => {
  locations = [location({ storage_type: 'ftp' })];
  mount();
  fireEvent.click(within(await menu()).getByRole('menuitem', { name: 'Edit' }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText('Keeps its stored setting until you change it here.')).toBeInTheDocument();
  fireEvent.click(within(dialog).getAllByRole('switch')[0]!);
  expect(within(dialog).queryByText('Keeps its stored setting until you change it here.')).not.toBeInTheDocument();
  expect(within(dialog).getByText('Enabled')).toBeInTheDocument();
});
