// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError } from 'axios';
import { afterEach, expect, it, vi } from 'vitest';

import { useSyncAllControllers } from '@/hooks/useSyncAllControllers';
import { api } from '@/lib/api/client';
import { controllersApi } from '@/lib/api/controllers';
import { renderWithProviders } from '@/test-utils';

const all = [
  { id: 'on-1', site_id: 'a', is_active: true },
  { id: 'off', site_id: 'a', is_active: false },
  { id: 'on-2', site_id: 'b', is_active: true },
];
const asked = vi.fn();

function Probe({ site }: { site?: string }) {
  const syncAll = useSyncAllControllers();
  return <button onClick={async () => asked(await syncAll(site))}>Sync</button>;
}

/** The list as the server answers it: filtered by site and by `is_active`. */
const list = (rows = all) => vi.spyOn(api, 'get').mockImplementation(async (_url, config) => {
  const { site_id, is_active } = (config?.params ?? {}) as { site_id?: string; is_active?: boolean };
  const items = rows.filter((c) => (!site_id || c.site_id === site_id) && (is_active === undefined || c.is_active === is_active));
  return { data: { items, total: items.length } };
});
const run = async (site?: string) => {
  renderWithProviders(<Probe site={site} />);
  await userEvent.setup().click(screen.getByRole('button', { name: 'Sync' }));
};

afterEach(() => { vi.restoreAllMocks(); asked.mockReset(); });

it('leaves disabled controllers out, so that they are no failures', async () => {
  list();
  const sync = vi.spyOn(controllersApi, 'sync').mockResolvedValue({ data: {} } as never);
  await run();
  expect(await screen.findByText('Sync initiated for 2 controllers.')).toBeInTheDocument();
  expect(sync.mock.calls.map(([id]) => id)).toEqual(['on-1', 'on-2']);
  await waitFor(() => expect(asked).toHaveBeenCalledWith(2));
});

it('leaves the row of a PBX out, and still reads every page of the list', async () => {
  const pages = [[{ id: 'pbx', config: { paired_from: 'voip.pbx' } }], [{ id: 'on-3', config: {} }]];
  vi.spyOn(api, 'get').mockImplementation(async (_url, config) => (
    { data: { items: pages[Number((config?.params as { page?: number }).page ?? 1) - 1] ?? [], total: 2 } }
  ));
  const sync = vi.spyOn(controllersApi, 'sync').mockResolvedValue({ data: {} } as never);
  await run();
  expect(await screen.findByText('Sync initiated for 1 controller.')).toBeInTheDocument();
  expect(sync.mock.calls.map(([id]) => id)).toEqual(['on-3']);
});

it('leaves a Grandstream entry out, which the server refuses to sync', async () => {
  list([...all, { id: 'phone', site_id: 'a', is_active: true, controller_type: 'grandstream' } as (typeof all)[number]]);
  const sync = vi.spyOn(controllersApi, 'sync').mockResolvedValue({ data: {} } as never);
  await run();
  expect(await screen.findByText('Sync initiated for 2 controllers.')).toBeInTheDocument();
  expect(sync.mock.calls.map(([id]) => id)).toEqual(['on-1', 'on-2']);
});

it('keeps to the site it is given', async () => {
  list();
  const sync = vi.spyOn(controllersApi, 'sync').mockResolvedValue({ data: {} } as never);
  await run('b');
  expect(await screen.findByText('Sync initiated for 1 controller.')).toBeInTheDocument();
  expect(sync.mock.calls.map(([id]) => id)).toEqual(['on-2']);
});

it('says that there is nothing to sync when every controller is disabled', async () => {
  list([all[1]]);
  const sync = vi.spyOn(controllersApi, 'sync');
  await run();
  expect(await screen.findByText('There is no enabled controller.')).toBeInTheDocument();
  expect(sync).not.toHaveBeenCalled();
  await waitFor(() => expect(asked).toHaveBeenCalledWith(0));
});

it('gives the reason of a refused sync', async () => {
  list();
  const refusal = new AxiosError('x', undefined, undefined, undefined, { status: 409, data: { detail: 'Already syncing.' } } as never);
  vi.spyOn(controllersApi, 'sync').mockImplementation(async (id) => {
    if (id === 'on-2') throw refusal;
    return { data: {} } as never;
  });
  await run();
  expect(await screen.findByText('Started 1 controller; 1 failed. Already syncing.')).toBeInTheDocument();
});

it('does not say "no controller" when the list could not be read', async () => {
  vi.spyOn(api, 'get').mockRejectedValue(new Error('down'));
  await run();
  expect(await screen.findByText('Controller sync failed')).toBeInTheDocument();
  expect(screen.queryByText('Nothing to sync')).toBeNull();
  await waitFor(() => expect(asked).toHaveBeenCalledWith(null));
});
