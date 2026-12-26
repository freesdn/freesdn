// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A bulk test said "Success" when every delivery had failed, an event typed but not added was dropped (and no event
 * means every event), the example event does not exist, and deleting the webhook of an integration did not say that
 * the integration goes with it. It is not deleted here any more: the server refuses it now, and an older one deleted
 * the integration too.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { fillIn, renderWithProviders } from '@/test-utils';
import WebhooksPage from '../WebhooksPage';

const hook = (id: string, name: string) => ({
  id, name, url: `https://${id}.example.invalid/hook`, event_types: ['device.status.changed'], enabled: true,
  retry_count: 3, failure_count: 0, success_count: 2, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
});
// The names do not match on purpose: a webhook can be renamed, only the id ties the two together.
const INTEGRATION = { id: 'i1', name: 'On-call flow', webhook_id: 'pager', integration_type: 'n8n', is_enabled: true, event_subscriptions: [] };

const oldAdapter = api.defaults.adapter;
let results: Record<string, string>;
let integrationsFail: boolean;
let writes: { method: string; path: string; body: unknown }[];

beforeEach(() => {
  results = {};
  integrationsFail = false;
  writes = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const method = config.method ?? 'get';
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (method !== 'get') writes.push({ method, path, body: config.data ? JSON.parse(String(config.data)) : undefined });
    if (path.endsWith('/test')) return reply({ status: results[path.split('/')[2]] ?? 'delivered', response_status: 200, response_time_ms: 143.28399999882095 });
    if (path === '/webhooks') return reply({ items: [hook('pager', 'Ops pager'), hook('sink', 'Audit sink')], total: 2 });
    if (path === '/integrations') {
      if (integrationsFail) throw Object.assign(new Error('down'), { config, response: { status: 500, data: {} } });
      return reply({ items: [INTEGRATION], total: 1 });
    }
    if (path.endsWith('/deliveries')) {
      return reply({
        items: [{ id: 'd1', webhook_id: 'pager', event_type: 'alert.fired', status: 'delivered', attempt_number: 1, response_code: 200, created_at: '2026-12-20T10:00:00Z' }],
        total: 1,
      });
    }
    return reply({});
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const menu = async (user: ReturnType<typeof userEvent.setup>, name: string, item: string) => {
  await user.click(await screen.findByRole('button', { name: `Actions for ${name}` }));
  await user.click(await screen.findByRole('menuitem', { name: item }));
};

describe('bulk test', () => {
  const testAll = async () => {
    const user = userEvent.setup();
    renderWithProviders(<WebhooksPage />);
    await screen.findByText('Ops pager');
    await user.click(screen.getByRole('checkbox', { name: 'Select all rows' }));
    const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
    await user.click(within(bar).getByRole('button', { name: 'Test' }));
  };

  it('counts a delivery that failed as failed', async () => {
    results = { pager: 'failed', sink: 'retrying' };
    await testAll();
    expect(await screen.findByText('2 of 2 failed')).toBeInTheDocument();
    expect(screen.queryByText('Success')).toBeNull();
  });

  it('one test says how long it took in whole milliseconds', async () => {
    const user = userEvent.setup();
    renderWithProviders(<WebhooksPage />);
    await menu(user, 'Audit sink', 'Test webhook');
    expect(await screen.findByText(/143\s?ms/)).toBeInTheDocument();
  });

  it('says so when all were delivered', async () => {
    await testAll();
    expect(await screen.findByText('2 of 2 done')).toBeInTheDocument();
  });
});

describe('create webhook', () => {
  const openCreate = async () => {
    const user = userEvent.setup();
    renderWithProviders(<WebhooksPage />);
    await screen.findByText('Ops pager');
    await user.click(screen.getByRole('button', { name: 'Add webhook' }));
    const dialog = await screen.findByRole('dialog');
    return { user, dialog, events: within(dialog).getByRole('textbox', { name: 'Event types' }) };
  };

  it('shows an event that exists as the example', async () => {
    const { events } = await openCreate();
    expect(events).toHaveAttribute('placeholder', 'device.status.changed');
  });

  it('names the event its remove button takes away', async () => {
    const { user, dialog, events } = await openCreate();
    await fillIn(user, events, 'alert.fired');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    await user.click(within(dialog).getByRole('button', { name: 'Remove alert.fired' }));
    expect(within(dialog).queryByText('alert.fired')).toBeNull();
  });

  it('keeps an event that was typed but not added', async () => {
    const { user, dialog, events } = await openCreate();
    await fillIn(user, within(dialog).getByRole('textbox', { name: 'Name' }), 'New');
    await fillIn(user, within(dialog).getByRole('textbox', { name: 'URL' }), 'https://new.example.invalid/x');
    await fillIn(user, events, 'alert.fired');
    await user.click(within(dialog).getByRole('button', { name: 'Create webhook' }));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body).toMatchObject({ event_types: ['alert.fired'] });
  });
});

function Where() {
  return <span data-testid="where">{useLocation().pathname}</span>;
}

describe('the webhook of an integration', () => {
  it('is marked, and cannot be deleted here: the page leads to the integration', async () => {
    const user = userEvent.setup();
    renderWithProviders(<WebhooksPage />);
    const row = (await screen.findByText('Ops pager')).closest('tr') as HTMLElement;
    expect(await within(row).findByRole('link', { name: 'Integration: On-call flow' })).toHaveAttribute('href', '/integrations');
    await menu(user, 'Ops pager', 'Delete');
    let ask = await screen.findByRole('alertdialog');
    expect(ask).toHaveTextContent('The integration "On-call flow" uses this webhook. Delete the integration instead: its webhook goes with it.');
    expect(within(ask).queryByRole('button', { name: /Delete/ })).toBeNull();
    await user.click(within(ask).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(writes).toEqual([]);

    await menu(user, 'Audit sink', 'Delete');
    ask = await screen.findByRole('alertdialog');
    expect(ask).not.toHaveTextContent(/integration/i);
  });

  it('is left out of a bulk delete, by name', async () => {
    const user = userEvent.setup();
    renderWithProviders(<WebhooksPage />);
    await screen.findByRole('link', { name: 'Integration: On-call flow' });
    await user.click(screen.getByRole('checkbox', { name: 'Select all rows' }));
    const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
    await user.click(within(bar).getByRole('button', { name: 'Delete' }));
    const ask = await screen.findByRole('alertdialog', { name: 'Delete 1 webhook?' });
    expect(ask).toHaveTextContent('Left out, because an integration uses them: Ops pager. Delete the integration instead.');
    await user.click(within(ask).getByRole('button', { name: 'Delete webhooks' }));
    await waitFor(() => expect(writes).toEqual([{ method: 'delete', path: '/webhooks/sink', body: undefined }]));
  });

  it('is all that is selected: nothing is deleted, and the button leads to the integrations', async () => {
    const user = userEvent.setup();
    renderWithProviders(<><WebhooksPage /><Where /></>);
    const row = (await screen.findByText('Ops pager')).closest('tr') as HTMLElement;
    await within(row).findByRole('link', { name: 'Integration: On-call flow' });
    await user.click(within(screen.getByText('Ops pager').closest('tr') as HTMLElement).getByRole('checkbox'));
    const bar = screen.getByText(/^1 selected$/).closest('.fixed') as HTMLElement;
    await user.click(within(bar).getByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Open integrations' }));
    await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('/integrations'));
    expect(writes).toEqual([]);
  });

  it('does not claim there is none when the integrations could not be read', async () => {
    integrationsFail = true;
    const user = userEvent.setup();
    renderWithProviders(<WebhooksPage />);
    await menu(user, 'Audit sink', 'Delete');
    expect(await screen.findByRole('alertdialog')).toHaveTextContent(/could not be checked/);
  });
});

it('the delivery history names the webhook and each event', async () => {
  const user = userEvent.setup();
  renderWithProviders(<WebhooksPage />);
  await menu(user, 'Ops pager', 'View deliveries');
  const dialog = await screen.findByRole('dialog', { name: 'Delivery history: Ops pager' });
  expect(await within(dialog).findByText('alert.fired')).toBeInTheDocument();
  expect(within(dialog).queryByText(/Showing the first/)).not.toBeInTheDocument();
});

it('the delivery history says that there are more than it shows', async () => {
  const before = api.defaults.adapter as (c: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!/\/deliveries$/.test(String(config.url))) return before(config);
    const items = Array.from({ length: 20 }, (_, i) => ({
      id: `d${i}`, webhook_id: 'pager', event_type: 'alert.fired', status: 'delivered', attempt_number: 1, response_code: 200, created_at: '2026-12-20T10:00:00Z',
    }));
    return { config, data: { items, total: 57, page: 1, per_page: 20 }, status: 200, statusText: 'OK', headers: {} };
  };
  const user = userEvent.setup();
  renderWithProviders(<WebhooksPage />);
  await menu(user, 'Ops pager', 'View deliveries');
  const dialog = within(await screen.findByRole('dialog'));
  expect(await dialog.findAllByText('alert.fired')).toHaveLength(20);
  expect(dialog.getByText('Showing the first 20 of 57.')).toBeInTheDocument();
});
