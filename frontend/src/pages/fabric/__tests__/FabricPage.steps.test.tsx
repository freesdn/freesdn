// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every step offered only what the server lists for the source event, so "store a file" was missing after a snapshot
 * (E563), and "send notification" and "call a webhook" were missing everywhere: they accept JSON, which no event says
 * it produces. A step now also offers what works with the file the steps before it make.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import type { FabricEvent, FabricOperation } from '@/lib/api/fabric';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import FabricPage from '../FabricPage';
import { filesBefore, handoff } from '../fabricFlow';

const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
const op = (id: string, extra: Partial<FabricOperation> = {}): FabricOperation => ({
  id, title: id, description: '', input_schema: {}, produces: [], accepts: [], permission: null, write: false, feature: null, tier: 'native', provider_id: 'x', ...extra,
});
// The shapes of the server's own operations (cameras, network, storage and fabric).
const operations = [
  op('cameras.snapshot', { produces: ['image/jpeg'], permission: 'cameras.view' }),
  op('network.clients.list', { produces: ['application/json'], permission: 'network.view' }),
  op('storage.store_blob', { accepts: ['image/jpeg', 'blob'], permission: 'storage.write', write: true }),
  op('fabric.notify', { accepts: ['application/json'] }),
  op('fabric.log'),
];
const offline: FabricEvent = { event_type: 'device.offline', title: 'Device went offline', description: '', payload_schema: {}, produces: [], tier: 'native', provider_id: 'network' };
let steps: { operation_id: string; params: object }[];

beforeEach(() => {
  steps = [{ operation_id: 'cameras.snapshot', params: {} }, { operation_id: 'fabric.log', params: {} }];
  useAuthStore.setState({ isAuthenticated: true, user: { id: 'u', role: 'org_admin', is_org_admin: true, is_active: true, is_superuser: false, permissions: ['cameras.view', 'network.view', 'storage.write'] } as unknown as User });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: '', headers: {} }) as AxiosResponse;
    const url = String(config.url);
    if (url === '/fabric/catalog') return reply({ operations, events: [offline], ai_tools: [], counts: {} });
    if (url === '/fabric/connections') {
      return reply({ total: 1, connections: [{ id: 'c-1', organization_id: 'o', name: 'Keep a picture', description: null, enabled: true, source_event: 'device.offline', conditions: null, steps, cooldown_seconds: 0, last_run_at: null, run_count: 0, created_by: null, created_at: null, updated_at: null }] });
    }
    if (url === '/fabric/connections/suggest') {
      // What the server answers for an event without a file: the operations that accept nothing.
      const targets = operations.filter((o) => o.accepts.length === 0).map((o) => ({ ...o, match: 'data', allowed: true }));
      return reply({ source_event: 'device.offline', event: offline, targets, counts: { total: targets.length, allowed: targets.length } });
    }
    return reply({ items: [], total: 0 });
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; useAuthStore.setState(oldAuth); });

/** Opens the connection and waits for the server's list. */
async function openEdit(user: ReturnType<typeof userEvent.setup>) {
  renderWithProviders(<FabricPage />, { initialPath: '/fabric', routePath: '/fabric' });
  await user.click(await screen.findByRole('button', { name: /^Edit: / }));
  const dialog = await screen.findByRole('dialog');
  await within(dialog).findByText(/\d compatible operations/);
  return dialog;
}
async function choicesOf(user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, step: number) {
  await user.click(within(dialog).getByRole('combobox', { name: `Step ${step}` }));
  const options = await screen.findAllByRole('option');
  return new Map(options.map((o) => [operations.find((x) => o.textContent?.includes(x.id))!.id, o]));
}
const NO_FILE = /This step needs a file, and no step before it makes one/;

it('offers to store the file after a snapshot, and not before one', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  expect([...(await choicesOf(user, dialog, 1)).keys()]).not.toContain('storage.store_blob');
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('option')).toBeNull());
  const second = await choicesOf(user, dialog, 2);
  expect(second.get('storage.store_blob')).not.toHaveAttribute('aria-disabled', 'true');
  await user.click(second.get('storage.store_blob')!);
  expect(within(dialog).getByRole('combobox', { name: 'Step 2' })).toHaveTextContent('storage.store_blob');
  expect(within(dialog).queryByText(NO_FILE)).toBeNull();
});

// The flow map opens a step and adds one with a click only; the list under it does both with the keyboard.
it('opens a step and adds one without a mouse', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  const browse = () => within(dialog).getAllByRole('button', { name: /Browse compatible/i }).map((b) => b.getAttribute('aria-expanded'));
  expect(browse()).toEqual(['true', 'false']);
  const second = within(dialog).getByRole('combobox', { name: 'Step 2' }).closest<HTMLElement>('[tabindex="0"]')!;
  second.focus();
  await user.keyboard('{Enter}');
  expect(browse()).toEqual(['false', 'true']);
  const add = within(dialog).getByRole('button', { name: 'Add step' });
  add.focus();
  await user.keyboard('{Enter}');
  expect(browse()).toEqual(['false', 'false', 'true']);
});

it('offers to send a notification at any step', async () => {
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  expect(within(dialog).getByText(/4 compatible operations, 4 you can author/)).toBeInTheDocument();
  expect((await choicesOf(user, dialog, 1)).get('fabric.notify')).not.toHaveAttribute('aria-disabled', 'true');
});

it('locks an added operation the user has no permission for', async () => {
  useAuthStore.setState((s) => ({ user: { ...s.user!, permissions: ['cameras.view'] } }));
  const user = userEvent.setup();
  const dialog = await openEdit(user);
  const store = (await choicesOf(user, dialog, 2)).get('storage.store_blob')!;
  expect(store).toHaveAttribute('aria-disabled', 'true');
  expect(store).toHaveTextContent('needs storage.write');
});

it('says that a step will fail for want of a file', async () => {
  steps = [{ operation_id: 'fabric.log', params: {} }, { operation_id: 'storage.store_blob', params: {} }];
  const dialog = await openEdit(userEvent.setup());
  expect(within(dialog).getAllByText(NO_FILE)).toHaveLength(1);
});

it('hands on the last file made, past steps that make none, and takes any file for "blob"', () => {
  const byId = (id: string) => operations.find((o) => o.id === id) ?? null;
  const chain = ['cameras.snapshot', 'network.clients.list', 'fabric.log'].map((operation_id) => ({ operation_id }));
  expect([0, 1, 2, 3].map((i) => filesBefore(i, offline, chain, byId))).toEqual([[], ['image/jpeg'], ['image/jpeg'], ['image/jpeg']]);
  expect(handoff(['video/mp4'], ['image/jpeg', 'blob'])).toEqual({ kind: 'artifact', media: 'video/mp4' });
  expect(handoff(['blob'], ['image/jpeg'])).toEqual({ kind: 'artifact', media: 'blob' });
  expect(handoff(['application/json'], ['application/json'])).toEqual({ kind: 'data', media: null });
  expect(handoff([], ['blob'])).toEqual({ kind: 'data', media: null });
});
