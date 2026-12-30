// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The wizard named a signature header nothing sends, did not say what "no event ticked" means, and the templates
 * offered Slack and PagerDuty, which the wizard itself refuses because every delivery would fail. A bulk test said
 * "Success" when every delivery had failed.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import i18n from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { fillIn, renderWithProviders } from '@/test-utils';
import IntegrationsPage from '../IntegrationsPage';

const row = (id: string, name: string, integration_type = 'n8n') => ({
  id, name, webhook_id: `w-${id}`, integration_type, is_enabled: true, event_subscriptions: ['alert.fired'],
  delivery_count_7d: 0, success_count_7d: 0, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
});
const TYPES = [
  { id: 'n8n', label: 'n8n', description: 'Server text for n8n.', default_events: ['device.status.changed', 'alert.fired'], icon: 'Workflow' },
  { id: 'slack', label: 'Slack', description: 'Server text for Slack.', default_events: ['alert.fired'], use_instead: 'notifications', icon: 'x' },
  { id: 'pagerduty', label: 'PagerDuty', description: 'Server text for PagerDuty.', default_events: [], requires_plugin: 'pagerduty-incidents', icon: 'x' },
  { id: 'webhook', label: 'Generic Webhook', description: 'Server text for webhooks.', default_events: [], icon: 'x' },
  { id: 'newer', label: 'Newer type', description: 'Only the server knows it.', default_events: [], icon: 'x' },
];
const TEMPLATES = [
  { id: 'n8n-device-monitor', name: 'n8n Device Monitor', integration_type: 'n8n', description: 'd1', default_events: ['device.status.changed'] },
  { id: 'slack-critical-alerts', name: 'Slack Critical Alerts', integration_type: 'slack', description: 'd2', default_events: ['alert.fired'] },
  { id: 'pagerduty-incidents', name: 'PagerDuty Incident Bridge', integration_type: 'pagerduty', description: 'd3', default_events: ['alert.fired'] },
  { id: 'security-event-stream', name: 'Security Event Stream', integration_type: 'webhook', description: 'd4', default_events: [] },
];

const oldAdapter = api.defaults.adapter;
let testStatus: string;
let applied: unknown;
let holdApply: Promise<void> | undefined;
let lastDelivery: Record<string, unknown>;

beforeEach(() => {
  testStatus = 'delivered';
  applied = undefined;
  holdApply = undefined;
  lastDelivery = {};
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (path.endsWith('/test')) return reply({ status: testStatus, error: 'refused', response_code: 200, response_time_ms: 143.28399999882095 });
    if (path.endsWith('/apply')) {
      applied = JSON.parse(String(config.data));
      await holdApply;
    }
    if (path === '/integrations') return reply({ items: [{ ...row('a', 'On-call flow'), ...lastDelivery }, row('b', 'Change board')], total: 2 });
    if (path === '/integrations/types') return reply({ types: TYPES });
    if (path === '/integrations/event-categories') return reply({ categories: [{ name: 'Alert Events', events: ['alert.fired'] }] });
    if (path === '/integrations/templates') return reply({ templates: TEMPLATES });
    return reply({});
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const openWizard = async () => {
  const user = userEvent.setup();
  renderWithProviders(<IntegrationsPage />);
  await screen.findByText('On-call flow');
  await user.click(screen.getByRole('button', { name: 'Add integration' }));
  return { user, dialog: await screen.findByRole('dialog') };
};
const toEvents = async (type: RegExp) => {
  const { user, dialog } = await openWizard();
  await user.click(await within(dialog).findByRole('button', { name: type }));
  await user.click(within(dialog).getByRole('button', { name: 'Next' }));
  await fillIn(user, await within(dialog).findByRole('textbox', { name: 'Webhook URL' }), 'https://x.example.invalid/h');
  await user.click(within(dialog).getByRole('button', { name: 'Next' }));
  return { user, dialog };
};

describe('wizard', () => {
  it('the prefilled name follows the type, one that was typed stays', async () => {
    const { user, dialog } = await openWizard();
    await user.click(await within(dialog).findByRole('button', { name: /^n8n/ }));
    await user.click(within(dialog).getByRole('button', { name: /^Newer type/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Next' }));
    const name = await within(dialog).findByRole('textbox', { name: /name/i });
    expect(name).toHaveValue('Newer type');
    await user.clear(name);
    await fillIn(user, name, 'My flow');
    await user.click(within(dialog).getByRole('button', { name: /back|previous/i }));
    await user.click(await within(dialog).findByRole('button', { name: /^n8n/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Next' }));
    expect(await within(dialog).findByRole('textbox', { name: /name/i })).toHaveValue('My flow');
  }, 30_000);

  it('names the header FreeSDN really sends, and when', async () => {
    const { user, dialog } = await openWizard();
    await user.click(await within(dialog).findByRole('button', { name: /^n8n/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Next' }));
    expect(await within(dialog).findByText('X-Webhook-Signature')).toBeInTheDocument();
    expect(within(dialog).getByText('X-Webhook-Timestamp')).toBeInTheDocument();
    expect(within(dialog).getByText(/With a secret, FreeSDN signs/)).toBeInTheDocument();
    expect(within(dialog).queryByText('X-FreeSDN-Signature')).toBeNull();
  });

  it('says what no ticked event means: every event for a generic webhook', async () => {
    const { dialog } = await toEvents(/^Generic webhook/);
    expect(await within(dialog).findByText('With none ticked, every event except progress updates and personal notifications is sent.')).toBeInTheDocument();
  });

  it('says what no ticked event means: the defaults for n8n', async () => {
    const { dialog } = await toEvents(/^n8n/);
    expect(await within(dialog).findByText('With none ticked, the defaults are used: device.status.changed, alert.fired.')).toBeInTheDocument();
  });

  it("explains the types in the reader's language, a type it does not know in the server's words", async () => {
    const read = (ns: string) => JSON.parse(readFileSync(resolve(process.cwd(), `public/locales/es/${ns}.json`), 'utf8'));
    const es = i18n.createInstance();
    await es.init({
      lng: 'es', ns: ['common', 'integrations'], defaultNS: 'common',
      resources: { es: { common: read('common'), integrations: read('integrations') } },
    });
    const user = userEvent.setup();
    renderWithProviders(<I18nextProvider i18n={es}><IntegrationsPage /></I18nextProvider>);
    await screen.findByText('On-call flow');
    await user.click(screen.getByRole('button', { name: 'Agregar integración' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText(/Slack los rechaza/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/Server text/)).toBeNull();
    expect(within(dialog).getByText('Only the server knows it.')).toBeInTheDocument();
  });
});

it('a template that cannot work is not offered, and one without events says it sends everything', async () => {
  const user = userEvent.setup();
  renderWithProviders(<IntegrationsPage />);
  await screen.findByText('On-call flow');
  await user.click(screen.getByRole('button', { name: 'Use a template' }));
  const dialog = await screen.findByRole('dialog', { name: 'New integration from a template' });
  const slack = await within(dialog).findByRole('button', { name: /Slack Critical Alerts/ });
  expect(slack).toBeDisabled();
  expect(within(slack).getByText('Use notifications')).toBeInTheDocument();
  expect(within(dialog).getByRole('button', { name: /PagerDuty Incident Bridge/ })).toBeDisabled();
  expect(within(dialog).getByRole('button', { name: /n8n device monitor/ })).toBeEnabled();
  // The server calls it "Security Event Stream", but a webhook without events receives all of them.
  await user.click(within(dialog).getByRole('button', { name: /All events.*Sends every event except progress updates and personal notifications/ }));
  await fillIn(user, within(dialog).getByRole('textbox', { name: 'Webhook URL' }), 'https://x.example.invalid/h');
  await user.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(applied).toMatchObject({ name: 'All events', url: 'https://x.example.invalid/h' }));
});

it('a template whose window was closed before the answer came is still reported as created', async () => {
  let answer = () => {};
  holdApply = new Promise((resolve) => { answer = resolve; });
  const user = userEvent.setup();
  renderWithProviders(<IntegrationsPage />);
  await user.click(await screen.findByRole('button', { name: 'Use a template' }));
  const dialog = await screen.findByRole('dialog', { name: 'New integration from a template' });
  await user.click(await within(dialog).findByRole('button', { name: /n8n device monitor/ }));
  await fillIn(user, within(dialog).getByRole('textbox', { name: 'Webhook URL' }), 'https://x.example.invalid/h');
  await user.click(within(dialog).getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(applied).toBeDefined());
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  answer();
  expect(await screen.findByText('"n8n device monitor" created')).toBeInTheDocument();
  expect(screen.queryByText(/Cannot read properties/)).toBeNull();
});

it('a test says how long it took in whole milliseconds', async () => {
  const user = userEvent.setup();
  renderWithProviders(<IntegrationsPage />);
  await user.click(await screen.findByRole('button', { name: 'Actions for On-call flow' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Send test event' }));
  expect(await screen.findByText(/143\s?ms/)).toBeInTheDocument();
});

it('an address without https is refused with the reason', async () => {
  const { user, dialog } = await openWizard();
  await user.click(await within(dialog).findByRole('button', { name: /^n8n/ }));
  await user.click(within(dialog).getByRole('button', { name: 'Next' }));
  await fillIn(user, await within(dialog).findByRole('textbox', { name: 'Webhook URL' }), 'http://x.example.invalid/h');
  await user.click(within(dialog).getByRole('button', { name: 'Next' }));
  expect(await within(dialog).findByText('Must be a valid URL that starts with https://')).toBeInTheDocument();
});

it('a bulk test counts a delivery that failed as failed', async () => {
  testStatus = 'failed';
  const user = userEvent.setup();
  renderWithProviders(<IntegrationsPage />);
  await screen.findByText('On-call flow');
  await user.click(screen.getByRole('checkbox', { name: 'Select all rows' }));
  const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
  await user.click(within(bar).getByRole('button', { name: 'Test' }));
  expect(await screen.findByText('2 of 2 failed')).toBeInTheDocument();
  // One message that names them, not one for each without a name.
  expect(screen.getByText('On-call flow, Change board: refused')).toBeInTheDocument();
  expect(screen.queryByText('Test failed')).toBeNull();
  expect(screen.queryByText('Success')).toBeNull();
});

it('writes the type as n8n does, and which events it gets', async () => {
  renderWithProviders(<IntegrationsPage />);
  const cell = (await screen.findByText('On-call flow')).closest('td') as HTMLElement;
  expect(within(cell).getByText(/^n8n · (All events|\d+ event types?)$/)).toBeInTheDocument();
});

it.each(['failed', 'retrying'])('marks an integration whose newest delivery is %s', async (last_delivery_status) => {
  lastDelivery = { is_enabled: true, last_delivery_status };
  renderWithProviders(<IntegrationsPage />);
  const line = (await screen.findByText('On-call flow')).closest('tr') as HTMLElement;
  expect(line).toHaveTextContent('Last failed');
  const failing = screen.getAllByTestId('stat-card-body').find((b) => within(b).queryByText('Failing')) as HTMLElement;
  expect(failing).toHaveTextContent('1');
});

it('shares the list of events with the automation rule form', async () => {
  const { queryClient } = renderWithProviders(<IntegrationsPage />);
  await screen.findByText('On-call flow');
  queryClient.setQueryDefaults(['event-categories'], { gcTime: Infinity });
  await userEvent.setup().click(screen.getByRole('button', { name: 'Add integration' }));
  // The rule form maps over what is stored under this key.
  await waitFor(() => expect(queryClient.getQueryData(['event-categories'])).toEqual([{ name: 'Alert Events', events: ['alert.fired'] }]));
});

it('writes a large number of deliveries like the tile above the table', async () => {
  lastDelivery = { delivery_count_7d: 2904, success_count_7d: 2904 };
  renderWithProviders(<IntegrationsPage />);
  const cells = (await screen.findByText('On-call flow')).closest('tr') as HTMLElement;
  expect(within(cells).getByText('2,904')).toBeInTheDocument();
});
