// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Storage page called an appliance with a capacity warning "Degraded" (lost redundancy, in ZFS), one whose pool
 * cannot be opened "Healthy", an EMERGENCY alert information, a rebuild a scrub and a ready spare a fault. Over the
 * older REST API it showed "all clear", stopped services and "no tasks" for things FreeSDN never read there.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import type { StorageInventory } from '@/lib/api/controllers';
import { demoStorageInventory } from '@/demo/fixtures';
import { useAuthStore, type User } from '@/stores/authStore';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import StoragePage from '../StoragePage';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 40_000 });

const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
let inventory: StorageInventory;
let staged: { url?: string; data: Record<string, unknown> }[];
const signIn = (permissions: string[]) =>
  useAuthStore.setState({ user: { id: 'u', username: 'u', organization_id: 'o', permissions } as unknown as User, isAuthenticated: true });

beforeEach(() => {
  const demo = structuredClone(demoStorageInventory) as unknown as StorageInventory;
  inventory = { ...demo, alerts: [], health: { status: 'ok', pool_count: 1, alert_count: 0, critical_alert_count: 0 }, pools: [{ ...demo.pools[0], status: 'ONLINE', healthy: true }] };
  staged = [];
  signIn(['storage.view', 'storage.write']);
  api.defaults.adapter = async (config) => {
    const reply = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} } as AxiosResponse);
    const path = (config.url ?? '').split('?')[0];
    if (config.method === 'post') { staged.push({ url: config.url, data: JSON.parse(config.data).payload }); return reply({ id: 'ch' }, 201); }
    if (path === '/controllers/') return reply({ items: [{ id: 'nas', name: 'NAS', host: 'nas.lan' }], total: 1 });
    if (path === '/controllers/nas/storage') return reply(inventory);
    return reply([]);
  };
});
afterEach(() => { cleanup(); api.defaults.adapter = oldAdapter; useAuthStore.setState(oldAuth); });

async function open() {
  renderWithProviders(<StoragePage />, { queryClient: makeTestQueryClient() });
  return (await screen.findByText(/ of .* used · /)).parentElement!;
}
const alert = (level: string) => ({ level, klass: 'K', message: `${level} message`, at_ms: null, one_shot: false });

describe('health', () => {
  it('a warning alert is not a degraded pool', async () => {
    inventory.alerts = [alert('WARNING')];
    inventory.health = { status: 'warning', pool_count: 1, alert_count: 1, critical_alert_count: 0 };
    const line = await open();
    expect(line).toHaveTextContent('Needs attention');
    expect(line).not.toHaveTextContent('Degraded');
  });

  it.each(['UNAVAIL', 'SUSPENDED'])('a pool that is %s is a fault whatever the summary says', async (status) => {
    inventory.pools[0] = { ...inventory.pools[0], status, healthy: false };
    expect(await open()).toHaveTextContent('Fault');
  });

  it('an EMERGENCY alert counts as critical', async () => {
    inventory.alerts = [alert('EMERGENCY')];
    inventory.health.alert_count = 1;
    expect(await open()).toHaveTextContent('Fault');
    expect(screen.getByText('1 critical')).toBeInTheDocument();
    expect(screen.getByText('EMERGENCY message').closest('.rounded-lg')).toHaveClass('text-destructive');
  });
});

describe('what was not read', () => {
  it('over the older REST API alerts, services and tasks are not known', async () => {
    Object.assign(inventory, { transport: 'rest', services: [], data_protection: { snapshot_tasks: 0, replication: 0, cloudsync: 0 } });
    expect(await open()).toHaveTextContent('Pools healthy');
    expect(screen.getAllByText('not read over the older REST API')).toHaveLength(2);
    expect(screen.queryByText('all clear')).toBeNull();
    expect(screen.queryByText('stopped')).toBeNull();
    expect(screen.getByText('FreeSDN does not read services over the older REST API.')).toBeInTheDocument();
  });

  it('an appliance the server calls "unknown" is not healthy', async () => {
    inventory.health.status = 'unknown';
    expect(await open()).toHaveTextContent('Pools healthy');
  });

  it('what a read did not give is not "none" over the current API either', async () => {
    Object.assign(inventory, {
      unread: ['alerts', 'services', 'snapshot_tasks', 'replication', 'cloudsync'],
      health: { status: 'ok', pool_count: 1, alert_count: null, critical_alert_count: null },
      services: [],
      data_protection: { snapshot_tasks: null, replication: null, cloudsync: null },
    });
    expect(await open()).toHaveTextContent('Pools healthy');
    expect(screen.getAllByText('could not be read')).toHaveLength(2);
    expect(screen.getByText('FreeSDN could not read the services of this appliance.')).toBeInTheDocument();
    expect(screen.queryByText('none reported')).toBeNull();
    expect(screen.queryByText('no tasks reported')).toBeNull();
  });

  it('one kind of task that was not read leaves the others and is marked', async () => {
    Object.assign(inventory, { unread: ['replication'], data_protection: { snapshot_tasks: 2, replication: null, cloudsync: 1 } });
    await open();
    expect(screen.getByText('Snapshots: 2 · Replication: ? · Cloud: 1')).toBeInTheDocument();
  });

  it('no task among those that were read is not "no tasks"', async () => {
    Object.assign(inventory, { unread: ['replication'], data_protection: { snapshot_tasks: 0, replication: null, cloudsync: 0 } });
    await open();
    expect(screen.getByText('could not be read')).toBeInTheDocument();
    expect(screen.queryByText('no tasks reported')).toBeNull();
  });

  it('a service the appliance did not list is unknown, not stopped', async () => {
    inventory.services = [{ service: 'ssh', state: 'STOPPED', enabled: false }];
    await open();
    expect(screen.getByText('SSH').parentElement).toHaveTextContent('stopped');
    expect(screen.getByText('NFS').parentElement).toHaveTextContent('unknown');
  });
});

describe('pools and disks', () => {
  it('a rebuild is called a rebuild, with its progress', async () => {
    inventory.pools[0].scrub = { function: 'RESILVER', state: 'SCANNING', errors: 0, percentage: 46.2, finished_at_ms: null };
    await open();
    expect(screen.getByText(/^Rebuild running/)).toHaveTextContent('46.2%');
    const scrub = screen.getByRole('button', { name: `Scrub: ${inventory.pools[0].name}` });
    expect(scrub).toBeDisabled();
    expect(scrub).toHaveAttribute('title', 'A rebuild is running');
  });

  it('a finished rebuild is not a clean scrub', async () => {
    inventory.pools[0].scrub = { function: 'RESILVER', state: 'FINISHED', errors: 0, percentage: 100, finished_at_ms: 1 };
    await open();
    expect(screen.getByText(/^Rebuild finished/)).toBeInTheDocument();
    expect(screen.queryByText(/^Scrub finished/)).toBeNull();
  });

  it('a spare is ready or in use, not at fault', async () => {
    const disk = inventory.disks[0];
    inventory.disks = [{ ...disk, name: 'sdx', zfs_status: 'AVAIL' }, { ...disk, name: 'sdy', zfs_status: 'INUSE' }, { ...disk, name: 'sdz', zfs_status: 'FAULTED' }];
    await open();
    expect(screen.getByText('Spare, ready')).not.toHaveClass('text-destructive');
    expect(screen.getByText('Spare, in use')).toHaveClass('text-warning');
    expect(screen.getByText('Faulted')).toHaveClass('text-destructive');
  });
});

describe('writes', () => {
  it('the three tables have a search field of their own name', async () => {
    await open();
    for (const what of ['Search disks…', 'Search datasets…', 'Search snapshots…']) expect(screen.getByPlaceholderText(what)).toBeInTheDocument();
  });

  it('without storage.write the buttons are off and say why', async () => {
    signIn(['storage.view']);
    await open();
    const pool = inventory.pools[0].name;
    // The buttons of a pool, a dataset and a snapshot name it.
    for (const name of ['New pool', 'New dataset', `Scrub: ${pool}`, `Dataset: ${pool}`, `Snapshot: ${inventory.datasets[0].id}`, `Delete ${inventory.snapshots[0].id}`]) {
      expect(screen.getByRole('button', { name })).toBeDisabled();
      expect(screen.getByRole('button', { name })).toHaveAttribute('title', 'Changes here need the storage.write permission, which site admins and above have.');
    }
  });

  it('a dataset path inside the pool is taken, a mount path is not', async () => {
    const user = userEvent.setup();
    await open();
    const pool = inventory.pools[0].name;
    await user.click(screen.getByRole('button', { name: 'New dataset' }));
    const dialog = await screen.findByRole('dialog');
    const path = within(dialog).getByLabelText('Dataset path');
    const submit = within(dialog).getByRole('button', { name: 'Stage dataset' });
    for (const wrong of ['/mnt/tank/media', 'media/', 'media//photos', 'a/b/c/d/e/f/g/h']) {
      await user.clear(path);
      await user.type(path, wrong);
      await user.click(submit);
      expect(await within(dialog).findByText(/no "\/" at the start or end/)).toBeInTheDocument();
    }
    expect(staged).toEqual([]);
    await user.clear(path);
    await user.type(path, 'media/photos');
    await user.click(submit);
    await waitFor(() => expect(staged).toHaveLength(1));
    expect(staged[0].data).toMatchObject({ name: `${pool}/media/photos` });
  });
});

it('does not call the boot disks unassigned', async () => {
  const disk = inventory.disks[0];
  const plain = { ...disk, pool: null, vdev_type: null, zfs_status: null };
  inventory.disks = [
    { ...plain, name: 'boot0', unused: false }, { ...plain, name: 'free0', unused: true }, { ...plain, name: 'asked0', unused: null },
  ];
  await open();
  const row = async (name: string) => (await screen.findByText(name)).closest('tr') as HTMLElement;
  expect(await row('boot0')).toHaveTextContent('In use');
  expect(await row('free0')).toHaveTextContent('Unassigned');
  expect(await row('asked0')).not.toHaveTextContent(/unassigned|in use/i);
});

describe('redundancy', () => {
  it.each([
    ['STRIPE', 1, 'No redundancy: one failed disk can lose the pool'],
    ['UNKNOWN', 0, 'Redundancy not reported'],
    ['MIRROR', 2, 'Mirror · 2-wide'],
    ['RAIDZ2', 6, 'RAIDZ2 · 6-wide'],
  ])('a pool whose weakest part is %s says so', async (type, width, text) => {
    inventory.pools[0].redundancy = { type, width, vdevs: 1 };
    await open();
    expect(await screen.findByText(text)).toBeInTheDocument();
  });
});

it('an appliance without a pool says so, and is not "0/0 healthy"', async () => {
  inventory.pools = [];
  inventory.health = { status: 'ok', pool_count: 0, alert_count: 0, critical_alert_count: 0 };
  await open();
  expect(screen.queryByText(/0\/0/)).toBeNull();
  expect(screen.getByText('No pools on this appliance yet.')).toBeInTheDocument();
});
