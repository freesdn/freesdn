// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * E547, project decision 2026-12-22: in a channel with several providers the default one sends and the others are
 * backups. The page says which one sends, in what order the backups follow, and that Discord, ntfy, Gotify and a
 * generic webhook are one channel. A server that does not send `send_order` has no backups: the page says nothing.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';

import NotificationProvidersPage from '../NotificationProvidersPage';
import { notificationApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    notificationApi: { ...actual.notificationApi, getProviders: vi.fn(), getProviderTypes: vi.fn() },
  };
});

const provider = (name: string, provider_type: string, channel: string, more: Record<string, unknown> = {}) => ({
  id: `id-${name}`, name, provider_type, channel, is_enabled: true, is_default: false, is_verified: true,
  last_error: null, last_verified_at: null, rate_limit_per_hour: 100, rate_limit_per_day: 1000, config_summary: {},
  created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z', ...more,
});
const PROVIDERS = [
  provider('Alpha Gotify', 'gotify', 'webhook', { send_order: 3 }),
  provider('Beta ntfy', 'ntfy', 'webhook', { send_order: 2 }),
  provider('Zulu Discord', 'discord', 'webhook', { send_order: 1, is_default: true }),
  provider('Old hook', 'generic_webhook', 'webhook', { send_order: null, is_enabled: false }),
  provider('Mail one', 'smtp', 'email', { send_order: 1, is_default: true }),
  provider('Mail two', 'mailgun', 'email', { send_order: 2 }),
  provider('Team Slack', 'slack_webhook', 'slack', { send_order: 1 }),
];
const TYPES = [
  { type: 'smtp', name: 'SMTP', channel: 'email', config_schema: {} },
  { type: 'ntfy', name: 'ntfy', channel: 'webhook', config_schema: {} },
  { type: 'twilio_sms', name: 'Twilio SMS', channel: 'sms', config_schema: {} },
];
const RULE = /The others are backups: they send only when it fails/;

const show = (providers: unknown[]) => {
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: providers } as never);
  renderWithProviders(
    <Routes><Route path="/notification-providers/:tab" element={<NotificationProvidersPage />} /></Routes>,
    { initialPath: '/notification-providers/providers' },
  );
};
const row = async (name: string) => (await screen.findByText(name)).closest('tr')!;

beforeEach(() => {
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: TYPES } as never);
});

it('says what each provider does, channel by channel and in the order they are tried', async () => {
  show(PROVIDERS);
  expect(within(await row('Zulu Discord')).getByText('Sends')).toBeInTheDocument();
  expect(within(await row('Beta ntfy')).getByText('Backup number 1, sends only when the ones before it fail')).toBeInTheDocument();
  expect(within(await row('Alpha Gotify')).getByText('Backup number 2, sends only when the ones before it fail')).toBeInTheDocument();
  expect(within(await row('Old hook')).getByText('Off')).toBeInTheDocument();
  expect(within(await row('Mail two')).getByText('Backup, sends only when the default fails')).toBeInTheDocument();
  expect(within(await row('Team Slack')).getByText('Sends')).toBeInTheDocument();

  const text = screen.getAllByRole('row').map((r) => r.textContent ?? '');
  const at = (name: string) => text.findIndex((line) => line.includes(name));
  expect(at('Zulu Discord')).toBeLessThan(at('Beta ntfy'));
  expect(at('Beta ntfy')).toBeLessThan(at('Alpha Gotify'));
  expect(at('Alpha Gotify')).toBeLessThan(at('Old hook'));
  expect(screen.getByRole('rowheader', { name: /Webhook.*3 enabled, only one sends/ })).toBeInTheDocument();
  expect(screen.getByText(RULE)).toHaveTextContent(/Discord, ntfy, Gotify and generic webhooks share one channel/);
});

it('a backup without a default does not speak of one', async () => {
  show([provider('First', 'smtp', 'email', { send_order: 1 }), provider('Second', 'mailgun', 'email', { send_order: 2 })]);
  expect(within(await row('Second')).getByText('Backup, sends only when the first one fails')).toBeInTheDocument();
});

it('the dialog says so when a second provider of the channel is on', async () => {
  const user = userEvent.setup();
  show(PROVIDERS);
  await row('Mail two');
  await user.click(screen.getByRole('button', { name: 'Add provider' }));
  const dialog = await screen.findByRole('dialog');
  await user.click(within(dialog).getByRole('button', { name: /SMTP/ }));
  const note = await within(dialog).findByRole('note');
  expect(note).toHaveTextContent('Already enabled for Email: Mail one, Mail two.');
  expect(note).toHaveTextContent(RULE);
  await user.click(within(dialog).getByRole('switch', { name: 'Enabled' }));
  expect(within(dialog).queryByRole('note')).toBeNull();
});

it('the first provider of a channel gets no such note', async () => {
  const user = userEvent.setup();
  show(PROVIDERS);
  await row('Mail two');
  await user.click(screen.getByRole('button', { name: 'Add provider' }));
  const dialog = await screen.findByRole('dialog');
  await user.click(within(dialog).getByRole('button', { name: /Twilio SMS/ }));
  await within(dialog).findByRole('switch', { name: 'Enabled' });
  expect(within(dialog).queryByRole('note')).toBeNull();
});

it('says nothing about backups when the server does not send the order', async () => {
  show(PROVIDERS.map(({ send_order: _order, ...rest }: Record<string, unknown>) => rest));
  await row('Mail two');
  expect(screen.queryByText(RULE)).toBeNull();
  expect(screen.queryByText('Sends')).toBeNull();
  expect(screen.queryByText(/^Backup/)).toBeNull();
  expect(screen.queryByRole('rowheader')).toBeNull();
});
