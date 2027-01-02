// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Storage page showed the first appliance of the list until one was picked, and fell back to the first one when the
 * picked one was removed. A dialog stayed open meanwhile and staged its change for the appliance that was shown now: a
 * snapshot or dataset of the same name on another TrueNAS.
 */
import type { AxiosResponse } from 'axios';
import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { demoStorageInventory } from '@/demo/fixtures';
import { useAuthStore, type User } from '@/stores/authStore';
import { makeTestQueryClient, renderWithProviders, turns } from '@/test-utils';
import StoragePage from '../StoragePage';

vi.setConfig({ testTimeout: 40_000 });

const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
const nas = (id: string, name: string) => ({ id, name, host: `${id}.example.test` });
const HOME = nas('home', 'Home NAS');
const OTHER = nas('other', 'Attic NAS');
let listed: ReturnType<typeof nas>[];
let staged: string[];
/** Keeps the answer to a change open until it is called. */
let answer: (() => void) | null;
let waits = false;

beforeEach(() => {
  listed = [HOME];
  staged = [];
  answer = null;
  waits = false;
  useAuthStore.setState({ user: { id: 'u', username: 'u', organization_id: 'o', permissions: ['storage.view', 'storage.write'] } as unknown as User, isAuthenticated: true });
  api.defaults.adapter = async (config) => {
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: '', headers: {} } as AxiosResponse);
    const path = (config.url ?? '').split('?')[0]!;
    if (config.method === 'post') {
      staged.push(path);
      if (waits) await new Promise<void>((resolve) => { answer = resolve; });
      return reply({ id: 'ch-1', status: 'pending' });
    }
    if (path === '/controllers/') return reply({ items: listed, total: listed.length });
    const of = /^\/controllers\/(\w+)\/storage$/.exec(path);
    if (of) return reply({ ...structuredClone(demoStorageInventory), system: { ...demoStorageInventory.system, hostname: `${of[1]}-box` } });
    return reply([]);
  };
});
afterEach(() => { cleanup(); api.defaults.adapter = oldAdapter; useAuthStore.setState(oldAuth); });

async function open() {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  // As in the app (lib/queryClient.ts): what was read stays known when another appliance is shown.
  queryClient.setDefaultOptions({ queries: { retry: false, staleTime: 300_000, gcTime: 300_000 } });
  renderWithProviders(<StoragePage />, { queryClient });
  await screen.findByRole('button', { name: 'New dataset' });
  const listNow = async (now: typeof listed) => {
    listed = now;
    // What the WebSocket does after the sync of any controller.
    await act(async () => { await queryClient.invalidateQueries({ queryKey: ['controllers'] }); });
  };
  return { user, listNow };
}

it('the page stays on the appliance it shows when another one becomes the first', async () => {
  const { user, listNow } = await open();
  await user.click(screen.getByRole('button', { name: 'New dataset' }));
  await user.type(within(await screen.findByRole('dialog')).getByLabelText('Dataset path'), 'media/photos');
  await listNow([OTHER, HOME]);
  const dialog = screen.getByRole('dialog');
  expect(within(dialog).getByLabelText('Dataset path')).toHaveValue('media/photos');
  await user.click(within(dialog).getByRole('button', { name: 'Stage dataset' }));
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0]).toContain('/gateway-storage/home/');
});

it('a dialog of an appliance that was removed closes and stages nothing on another one', async () => {
  listed = [OTHER, HOME];
  const { user, listNow } = await open();
  // The first one was read when the page opened, so its figures are there at once.
  await user.click(screen.getByRole('button', { name: 'Home NAS' }));
  expect(await screen.findByRole('heading', { name: 'home-box' })).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'New dataset' }));
  await user.type(within(await screen.findByRole('dialog')).getByLabelText('Dataset path'), 'media/photos');
  await listNow([OTHER]);
  expect(await screen.findByText('other-box')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(staged).toEqual([]);
});

it.each([[false, 'opens its pending changes'], [true, 'opens nothing when another appliance is shown by then']])('an answer (%s) %s', async (removed) => {
  listed = [OTHER, HOME];
  waits = true;
  const { user, listNow } = await open();
  await user.click(screen.getByRole('button', { name: 'Home NAS' }));
  await screen.findByRole('heading', { name: 'home-box' });
  await user.click(screen.getByRole('button', { name: 'New dataset' }));
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByLabelText('Dataset path'), 'media/photos');
  await user.click(within(dialog).getByRole('button', { name: 'Stage dataset' }));
  await waitFor(() => expect(staged).toHaveLength(1));
  if (removed) {
    await listNow([OTHER]);
    await screen.findByText('other-box');
  }
  act(() => answer!());
  await turns();
  const panel = { name: /^Pending changes/i };
  if (removed) expect(screen.queryByRole('dialog', panel)).not.toBeInTheDocument();
  else expect(await screen.findByRole('dialog', panel)).toBeInTheDocument();
});
