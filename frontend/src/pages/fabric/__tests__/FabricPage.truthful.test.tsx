// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21: "It is live" for a disabled connection, a Test that ran the steps at once without a word
 * and with empty data, an operation that acts at once with no mark, and failed reads shown as "No runs yet" or as an
 * empty catalog.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import FabricPage from '../FabricPage';

const oldAdapter = api.defaults.adapter;
let failing: RegExp | null;
let writes: Array<{ url: string; body: Record<string, unknown> }>;
let runReply: Record<string, unknown>;
let runs: unknown[];

const op = (id: string, extra: object) => ({ id, title: id, description: '', input_schema: {}, produces: [], accepts: [], permission: null, write: false, feature: null, tier: 'native', provider_id: 'x', ...extra });
const catalog = {
  operations: [op('voip.call.originate', { live_action: true, permission: 'voip:write' }), op('notifications.send', {})],
  events: [{ event_type: 'device.offline', title: 'Device went offline', description: '', payload_schema: { type: 'object', properties: { device_id: { type: 'string' }, down_seconds: { type: 'number' } } }, produces: [], tier: 'native', provider_id: 'network' }],
  ai_tools: [], counts: {},
};
const connection = (over: object) => ({
  id: 'c-1', organization_id: 'o', name: 'Call the on-call phone', description: null, enabled: true, source_event: 'device.offline', conditions: null,
  steps: [{ operation_id: 'voip.call.originate', params: {} }], cooldown_seconds: 0, last_run_at: null, run_count: 0, created_by: null, created_at: null, updated_at: null, ...over,
});
let connections: unknown[];

beforeEach(() => {
  failing = null;
  writes = [];
  runs = [];
  connections = [connection({})];
  runReply = { success: true, steps: [{ operation_id: 'voip.call.originate', success: true }] };
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    if (failing?.test(url)) throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: make({ detail: 'x' }, 503) });
    if (config.method !== 'get') {
      writes.push({ url, body: JSON.parse(String(config.data)) });
      return make(url.endsWith('/test') ? runReply : connection({}));
    }
    if (url === '/fabric/catalog') return make(catalog);
    if (url === '/fabric/connections') return make({ connections, total: connections.length });
    if (url.endsWith('/runs')) return make({ runs, total: runs.length });
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const open = (path = '/fabric') => renderWithProviders(<FabricPage />, { initialPath: path, routePath: path === '/fabric' ? '/fabric' : '/fabric/:tab' });

it('Test asks first, says what it skips and what acts at once, and sends the data typed', async () => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: /^Test: / }));
  const dialog = await screen.findByRole('dialog');
  expect(writes).toEqual([]);
  expect(within(dialog).getByText(/conditions and the cooldown are not checked/)).toBeInTheDocument();
  expect(within(dialog).getByText(/voip\.call\.originate/).parentElement).toHaveTextContent(/act at once/);
  const data = within(dialog).getByRole('textbox', { name: 'Trigger data (JSON)' });
  expect(JSON.parse((data as HTMLTextAreaElement).value)).toEqual({ device_id: '', down_seconds: 0 });
  fireEvent.change(data, { target: { value: '{"device_id":"sw-7"}' } });
  await user.click(within(dialog).getByRole('button', { name: 'Run the steps now' }));
  await waitFor(() => expect(writes).toEqual([{ url: '/fabric/connections/c-1/test', body: { payload: { device_id: 'sw-7' } } }]));
});

it('a test that failed says why, and the run history reads again', async () => {
  runReply = { success: false, steps: [{ operation_id: 'voip.call.originate', success: false, error: 'operation refused: ADAPTER_READ_ONLY is on' }] };
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: /^Test: / }));
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Run the steps now' }));
  expect(await screen.findByText('voip.call.originate: operation refused: ADAPTER_READ_ONLY is on')).toBeInTheDocument();
});

it('a disabled connection is not called live when it is saved', async () => {
  connections = [connection({ enabled: false })];
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: /^Edit: / }));
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Save changes' }));
  expect(await screen.findByText('It is disabled: enable it to let events run it.')).toBeInTheDocument();
  expect(writes[0].body.enabled).toBe(false);
  expect(screen.queryByText('The live wire was refreshed.')).toBeNull();
});

it('marks an operation that acts at once', async () => {
  open('/fabric/catalog');
  const row = (await screen.findAllByText('voip.call.originate')).find((e) => e.tagName === 'CODE')!.parentElement!;
  expect(within(row).getByText('acts at once')).toBeInTheDocument();
  expect(screen.getAllByText('acts at once')).toHaveLength(1);
});

it('a run history that could not be read says so', async () => {
  failing = /\/runs$/;
  const user = userEvent.setup();
  open();
  const row = (await screen.findByText('Call the on-call phone')).closest('tr') as HTMLElement;
  await user.click(within(row).getByRole('button', { name: /^Runs: / }));
  expect(await within(await screen.findByRole('dialog')).findByRole('alert')).toBeInTheDocument();
  expect(screen.queryByText('No runs yet.')).toBeNull();
});

it.each([['[redacted]', true], [{ status: 'offline' }, false]])('a run whose details are hidden (%s) says who sees them', async (trigger_payload, hidden) => {
  runs = [{ id: 'r1', connection_id: 'c1', source_event_type: 'device.offline', trigger_payload, success: false, steps: [], error: null, duration_ms: 12, created_at: null }];
  const user = userEvent.setup();
  open();
  const row = (await screen.findByText('Call the on-call phone')).closest('tr') as HTMLElement;
  await user.click(within(row).getByRole('button', { name: /^Runs: / }));
  expect(await screen.findByText('Failed')).toBeInTheDocument();
  expect(!!screen.queryByText(/^Only an organization admin or the person who created this connection sees/)).toBe(hidden);
});

it('a catalog that could not be read says so, and why nothing can be created', async () => {
  failing = /\/fabric\/catalog$/;
  connections = [];
  open();
  expect(await screen.findByRole('alert')).toHaveTextContent('The catalog of events and operations could not be read, so no connection can be created or edited.');
  for (const b of screen.getAllByRole('button', { name: 'Create connection' })) expect(b).toBeDisabled();
});

it('a catalog search without a match says so', async () => {
  const user = userEvent.setup();
  open('/fabric/catalog');
  await screen.findAllByText('voip.call.originate');
  await user.type(screen.getByRole('textbox', { name: 'Search sources and operations…' }), 'zzz');
  expect(await screen.findAllByText('Nothing matches this search.')).toHaveLength(2);
});

// Any other shape, the page's own example until 2026-12-22 included, was an empty group on a server before beta.3,
// which let every event through. A later one refuses it.
it.each([
  ['the old example', '{"all": [{"field": "name", "op": "eq", "value": "n8n_done"}]}'],
  ['an empty group', '{"logic": "and", "conditions": []}'],
  ['a condition without an operator', '{"conditions": [{"field": "name", "op": "eq", "value": "x"}]}'],
  ['a nested group that is empty', '{"conditions": [{"logic": "or", "conditions": []}]}'],
  ['an unknown logic', '{"logic": "not", "conditions": [{"field": "name", "operator": "eq", "value": "x"}]}'],
])('refuses conditions the server cannot read: %s', async (_name, text) => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: /^Edit: / }));
  const dialog = await screen.findByRole('dialog');
  fireEvent.change(within(dialog).getByRole('textbox', { name: 'Conditions (optional)' }), { target: { value: text } });
  await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
  expect(await screen.findByText('These conditions are not complete')).toBeInTheDocument();
  expect(writes).toEqual([]);
});

it.each([
  ['exists without a value', { conditions: [{ field: 'ip', operator: 'exists' }] }],
  ['a nested group without logic', { conditions: [{ conditions: [{ field: 'ip', operator: 'eq', value: '192.0.2.1' }] }] }],
])('takes what the server takes: %s', async (_name, conditions) => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: /^Edit: / }));
  const dialog = await screen.findByRole('dialog');
  fireEvent.change(within(dialog).getByRole('textbox', { name: 'Conditions (optional)' }), { target: { value: JSON.stringify(conditions) } });
  await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect(writes[0].body.conditions).toEqual(conditions);
});

it('takes its own example, and sends it as typed', async () => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: /^Edit: / }));
  const dialog = await screen.findByRole('dialog');
  const box = within(dialog).getByRole('textbox', { name: 'Conditions (optional)' }) as HTMLTextAreaElement;
  const example = box.placeholder;
  fireEvent.change(box, { target: { value: example } });
  await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect(writes[0].body.conditions).toEqual({ logic: 'and', conditions: [{ field: 'name', operator: 'eq', value: 'n8n_done' }] });
});

it('offers changes only to an organization admin, as the server does', async () => {
  const before = useAuthStore.getState().user;
  const as = (is_org_admin: boolean) => useAuthStore.setState({ user: makeUser({ role: is_org_admin ? 'org_admin' : 'site_admin', is_org_admin, permissions: ['*'] }) });
  const names = ['Create connection', 'Test: Call the on-call phone', 'Edit: Call the on-call phone', 'Disable: Call the on-call phone', 'Delete Call the on-call phone'];
  const note = 'Your access lets you view this page, but not change anything on it.';
  try {
    as(false);
    const view = open();
    await screen.findByText('Call the on-call phone');
    for (const name of names) expect(screen.getByRole('button', { name })).toBeDisabled();
    for (const runs of screen.getAllByRole('button', { name: /^Runs: / })) expect(runs).toBeEnabled();
    expect(screen.getByText(note)).toBeInTheDocument();
    view.unmount();
    as(true);
    open();
    await screen.findByText('Call the on-call phone');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Create connection' })).toBeEnabled());
    for (const name of names) expect(screen.getByRole('button', { name })).toBeEnabled();
    expect(screen.queryByText(note)).not.toBeInTheDocument();
  } finally {
    useAuthStore.setState({ user: before });
  }
});

it("says whose rights a connection runs with, and that a save makes somebody else's one's own", async () => {
  useAuthStore.setState({ user: makeUser({ id: 'me', role: 'admin', is_superuser: true }), isAuthenticated: true });
  connections = [connection({ id: 'c-1', name: 'Mine', created_by: 'me' }), connection({ id: 'c-2', name: 'Theirs', created_by: 'somebody' })];
  const user = userEvent.setup();
  open();
  for (const [name, said] of [['Mine', /It runs with your rights\./], ['Theirs', /Once you save it switched on, it runs with yours\./]] as const) {
    const row = (await screen.findByText(name)).closest('tr')!;
    await user.click(within(row).getByRole('button', { name: /^Edit: / }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(said)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  }
});

it('the icon buttons of a row name their connection', async () => {
  connections = [connection({}), connection({ id: 'c-2', name: 'Snapshot on motion', enabled: false })];
  open();
  await screen.findByText('Snapshot on motion');
  for (const name of ['Call the on-call phone', 'Snapshot on motion']) {
    for (const action of ['Test', 'Runs', 'Edit', name.startsWith('Call') ? 'Disable' : 'Enable'])
      expect(screen.getByRole('button', { name: `${action}: ${name}` })).toHaveAttribute('title', action);
  }
});
