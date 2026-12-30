// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the firmware page says about versions and jobs. A device whose newest version is unknown (every device on a new
 * installation) read "Update available" in the table and "Up to date" in the version view; that view was blank while
 * loading, after a failed read and with no match; a job that had not started counted its devices as in progress; and a
 * file of unknown size was "0 B".
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { deviceFirmwareStatus } from '@/demo/firmwareFixtures';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { firmwareApi } from '@/lib/api';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import FirmwarePage from '../FirmwarePage';

type Row = Record<string, unknown>;

const oldAdapter = api.defaults.adapter;
let answer: (path: string, res: AxiosResponse) => AxiosResponse | Promise<AxiosResponse>;

beforeEach(() => {
  window.localStorage.clear();
  answer = (_path, res) => res;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) =>
    answer(String(config.url).split('?')[0], (await demoAxiosAdapter(config)) as AxiosResponse);
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  window.localStorage.clear();
});

const render = (path = '/firmware') => renderWithProviders(<FirmwarePage />, { initialPath: path, routePath: '/firmware/:tab?' });
const byVersion = () => window.localStorage.setItem('freesdn-view:firmware', 'grouped');
const isDevices = (path: string) => path.includes('/firmware/devices');

function devices(res: AxiosResponse, rows: Row[]): AxiosResponse {
  return { ...res, data: { ...res.data, items: rows, total: rows.length } };
}

function unknownDevice(res: AxiosResponse): AxiosResponse {
  return devices(res, [{
    ...res.data.items[0],
    device_name: 'NEW-SW-01',
    current_version: '7.16.1',
    latest_version: null,
    is_up_to_date: false,
    update_available: false,
    critical_update_available: false,
  }]);
}

describe('a device whose newest version is unknown', () => {
  it('is unknown in the table', async () => {
    answer = (path, res) => (isDevices(path) ? unknownDevice(res) : res);
    render();
    const row = (await screen.findByText('NEW-SW-01')).closest('tr') as HTMLElement;
    expect(within(row).getByText('Unknown')).toBeInTheDocument();
    expect(within(row).queryByText('Update available')).not.toBeInTheDocument();
  }, 15_000);

  it('is unknown in the version view', async () => {
    byVersion();
    answer = (path, res) => (isDevices(path) ? unknownDevice(res) : res);
    render();
    await screen.findByText('NEW-SW-01');
    const panel = screen.getByRole('tabpanel');
    expect(within(panel).getByText('Unknown')).toBeInTheDocument();
    expect(within(panel).queryByText('Up to date')).not.toBeInTheDocument();
  }, 15_000);
});

describe('the version view without devices', () => {
  beforeEach(byVersion);

  it('says it is loading', async () => {
    answer = (path, res) => (isDevices(path) ? new Promise<AxiosResponse>(() => undefined) : res);
    render();
    expect((await screen.findByRole('tabpanel')).querySelector('[aria-busy="true"]')).not.toBeNull();
  }, 15_000);

  it('says the read failed', async () => {
    answer = (path, res) => (isDevices(path) ? Promise.reject(new Error('boom')) : res);
    render();
    expect(await within(await screen.findByRole('tabpanel')).findByRole('alert')).toBeInTheDocument();
  }, 15_000);

  it('says nothing matches', async () => {
    answer = (path, res) => (isDevices(path) ? devices(res, []) : res);
    render();
    expect(await within(await screen.findByRole('tabpanel')).findByText('No results found')).toBeInTheDocument();
  }, 15_000);
});

describe('the devices of an upgrade job', () => {
  // Four devices that wait for their turn.
  const waiting = (job: Row): Row => ({
    ...job,
    total_devices: 4,
    successful: 0,
    failed: 0,
    skipped: 0,
    error_message: null,
    device_ids: ['d1', 'd2', 'd3', 'd4'],
    devices: ['d1', 'd2', 'd3', 'd4'].map((id) => ({ device_id: id, device_name: id, status: 'pending' })),
  });

  async function openJob(change: (job: Row) => Row) {
    answer = (path, res) => (path.endsWith('/firmware/jobs')
      ? { ...res, data: { ...res.data, items: [change(waiting(res.data.items[0]))], total: 1 } }
      : res);
    const user = userEvent.setup();
    render('/firmware/jobs');
    await user.click(await screen.findByRole('button', { name: /^Actions for / }));
    await user.click(await screen.findByRole('menuitem', { name: 'View details' }));
    return (await screen.findByText('Staged rollout progress')).parentElement as HTMLElement;
  }

  it('counts waiting devices as pending', async () => {
    const legend = await openJob((job) => ({ ...job, status: 'pending' }));
    expect(within(legend).getByText('Pending (4)')).toBeInTheDocument();
    expect(within(legend).getByText('In progress (0)')).toBeInTheDocument();
  }, 15_000);

  it('goes by the state of the job when there are no device rows', async () => {
    const legend = await openJob((job) => ({ ...job, status: 'cancelled', devices: null }));
    expect(within(legend).getByText('In progress (0)')).toBeInTheDocument();
    expect(within(legend).getByText('Pending (0)')).toBeInTheDocument();
    expect(within(legend).getByText('Not run (4)')).toBeInTheDocument();
  }, 15_000);

  // The server's rows carry an id only, and so does the job's author.
  it('names its devices and who started it, and leaves the id of a removed device', async () => {
    const known = deviceFirmwareStatus[0];
    const me = useAuthStore.getState().user;
    act(() => useAuthStore.setState({ user: makeUser({ id: 'user-1', full_name: 'Demo Admin' }) }));
    try {
      await openJob((job) => ({
        ...job, status: 'failed', created_by: 'user-1',
        devices: [known.device_id, 'gone-1'].map((device_id) => ({ device_id, status: 'failed' })),
      }));
      expect(await screen.findByText(String(known.device_name))).toBeInTheDocument();
      expect(screen.queryByText(known.device_id)).not.toBeInTheDocument();
      expect(screen.getByText('gone-1')).toBeInTheDocument();
      expect(screen.getByText('Demo Admin')).toBeInTheDocument();
      expect(screen.queryByText('user-1')).not.toBeInTheDocument();
    } finally {
      act(() => useAuthStore.setState({ user: me }));
    }
  }, 15_000);
});

it('does not give a file of unknown size a size, and names the kind of release', async () => {
  answer = (path, res) => (path.endsWith('/firmware/')
    ? { ...res, data: { ...res.data, items: [{ ...res.data.items[0], file_size_bytes: null, release_type: 'hotfix' }], total: 1 } }
    : res);
  render('/firmware/repository');
  const size = (await screen.findByText('Size:')).parentElement as HTMLElement;
  expect(size).toHaveTextContent('Size:-');
  expect(screen.getByText('Hotfix')).toBeInTheDocument();
}, 15_000);

it('counts and checks only the ticked devices the search leaves showing', async () => {
  const user = userEvent.setup();
  const check = vi.spyOn(firmwareApi, 'checkUpdates').mockResolvedValue({ data: {} } as never);
  let names = ['CORE-SW', 'EDGE-SW'];
  answer = (path, res) => (isDevices(path)
    ? devices(res, names.map((name) => ({ ...res.data.items[0], device_id: `id-${name}`, device_name: name, update_available: false })))
    : res);
  render();
  for (const name of names) {
    await user.click(within((await screen.findByText(name)).closest('tr') as HTMLElement).getByRole('checkbox'));
  }
  expect(screen.getByText('2 selected')).toBeInTheDocument();
  names = ['EDGE-SW'];
  await user.type(screen.getByPlaceholderText('Search devices…'), 'edge');
  const bar = (await screen.findByText('1 selected')).parentElement?.parentElement as HTMLElement;
  await user.click(within(bar).getByRole('button', { name: 'Check for updates' }));
  await waitFor(() => expect(check).toHaveBeenCalledWith({ device_ids: ['id-EDGE-SW'] }));
  check.mockRestore();
}, 20_000);

it.each([
  // The catalog of files goes by the role, an upgrade by the permission (E660).
  ['who may upgrade and is no organization admin', false, ['firmware:read', 'firmware:upgrade'], true, false],
  ['an organization admin without the right to upgrade', true, ['firmware:read'], false, true],
])('asks each right by itself: %s', async (_name, is_org_admin, permissions, upgrades, uploads) => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  answer = (path, res) => (isDevices(path) ? devices(res, [{ ...res.data.items[0], device_name: 'OLD-SW-01', update_available: true }]) : res);
  useAuthStore.setState({ user: makeUser({ role: 'custom', is_org_admin, permissions }) });
  try {
    render();
    const row = (await screen.findByText('OLD-SW-01')).closest('tr') as HTMLElement;
    expect(screen.queryByText(/Your access lets you view this page/)).toBeNull();
    const upload = screen.getByRole('button', { name: 'Upload firmware' });
    if (uploads) expect(upload).toBeEnabled(); else expect(upload).toBeDisabled();
    await user.click(within(row).getByRole('button', { name: 'Actions for OLD-SW-01' }));
    expect((await screen.findByRole('menuitem', { name: 'Upgrade now' })).hasAttribute('data-disabled')).toBe(!upgrades);
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
}, 15_000);

it('says in the upgrade dialog why an upgrade cannot be started', async () => {
  const user = userEvent.setup();
  answer = (path, res) => (isDevices(path) ? devices(res, [{ ...res.data.items[0], device_name: 'OLD-SW-01', update_available: true }]) : res);
  render();
  const row = (await screen.findByText('OLD-SW-01')).closest('tr') as HTMLElement;
  await user.click(within(row).getByRole('button', { name: 'Actions for OLD-SW-01' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Upgrade now' }));
  const dialog = await screen.findByRole('dialog', { name: 'Upgrade firmware' });
  expect(within(dialog).getByRole('button', { name: 'Start upgrade' })).toBeDisabled();
  expect(within(dialog).getByText(/^An upgrade cannot be started here yet/)).toBeInTheDocument();
}, 15_000);

it('offers no change to an account that is no organization admin', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  answer = (path, res) => (isDevices(path) ? devices(res, [{ ...res.data.items[0], device_name: 'OLD-SW-01', update_available: true }]) : res);
  useAuthStore.setState({ user: makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['firmware:read', 'device:*'] }) });
  try {
    render();
    const row = (await screen.findByText('OLD-SW-01')).closest('tr') as HTMLElement;
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    await user.click(within(row).getByRole('button', { name: 'Actions for OLD-SW-01' }));
    expect(await screen.findByRole('menuitem', { name: 'Upgrade now' })).toHaveAttribute('data-disabled');
    // Looking for updates changes nothing: the server takes it from everyone who may read.
    expect(screen.getByRole('menuitem', { name: 'Check for updates' })).not.toHaveAttribute('data-disabled');
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
}, 15_000);

it('reads the devices and the counts again when an upgrade has ended', async () => {
  let status = 'running';
  const asked: string[] = [];
  answer = (path, res) => {
    asked.push(path);
    if (!/\/firmware\/jobs\/?$/.test(path)) return res;
    return { ...res, data: { ...res.data, items: [{ ...res.data.items[0], status }], total: 1 } };
  };
  render();
  await waitFor(() => expect(asked.filter((path) => /\/firmware\/jobs\/?$/.test(path))).toHaveLength(1));
  await waitFor(() => expect(asked.filter(isDevices)).toHaveLength(1));
  status = 'completed';
  await waitFor(() => expect(asked.filter(isDevices)).toHaveLength(2), { timeout: 9_000 });
  expect(asked.filter((path) => path.includes('/firmware/summary'))).toHaveLength(2);
}, 30_000);

it('the buttons of a stored firmware name it: 49 cards had the same two', async () => {
  render('/firmware/repository');
  const notes = (await screen.findAllByRole('button', { name: /^Release notes: ./ })).map((button) => button.getAttribute('aria-label'));
  expect(new Set(notes).size).toBe(notes.length);
  expect(screen.getAllByRole('button', { name: /^Download: ./ })[0]).toHaveAttribute('title', 'Download');
}, 20_000);

it('says why a job failed, and offers no retry of it: the server ends every such job as failed at once', async () => {
  const why = 'Catalog firmware execution is unavailable.';
  answer = (path, res) => (path.endsWith('/firmware/jobs')
    ? { ...res, data: { ...res.data, items: [{ ...res.data.items[0], id: 'j-1', status: 'failed', error_message: why }], total: 1 } }
    : res);
  const user = userEvent.setup();
  render('/firmware/jobs');
  await user.click((await screen.findByRole('button', { name: /^Actions for / })).closest('tr') as HTMLElement);
  expect(within((await screen.findByText('Staged rollout progress')).closest('td') as HTMLElement).getByText(why)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /^Actions for / }));
  expect((await screen.findAllByRole('menuitem')).map((item) => item.textContent)).toEqual(['Hide details']);
}, 20_000);
