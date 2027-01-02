// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the page says about the providers: a list that could not be read has no counts and no "Not configured"
 * channels, a provider nobody has verified yet is not failing, and "Add provider" is there once and works.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';

import NotificationProvidersPage from '../NotificationProvidersPage';
import { notificationApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, notificationApi: { ...actual.notificationApi, getProviders: vi.fn(), getProviderTypes: vi.fn(), updateProvider: vi.fn() } };
});

const provider = (over: Record<string, unknown>) => ({
  id: 'p-1', name: 'Ops mail', provider_type: 'smtp', channel: 'email', is_enabled: true, is_default: true, is_verified: false,
  last_error: null, last_verified_at: null, rate_limit_per_hour: 100, rate_limit_per_day: 1000,
  created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z', config_summary: {}, ...over,
});

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [provider({})] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({
    data: [{ type: 'smtp', name: 'SMTP server', channel: 'email', config_schema: {} }, { type: 'generic_webhook', name: 'Webhook (server name)', channel: 'webhook', config_schema: {} }],
  } as never);
});

function renderTab(tab: string) {
  const user = userEvent.setup();
  renderWithProviders(
    <Routes><Route path="/notification-providers/:tab" element={<NotificationProvidersPage />} /></Routes>,
    { initialPath: `/notification-providers/${tab}` },
  );
  return user;
}

const card = (title: string) => screen.getByText(title).closest('[data-testid="stat-card-body"]');
const readiness = async () => (await screen.findByText('Channel readiness')).closest('[data-slot="card"], .rounded-xl, .rounded-lg') as HTMLElement;

describe('a provider list that could not be read', () => {
  beforeEach(() => { vi.mocked(notificationApi.getProviders).mockRejectedValue(new Error('503')); });

  it('has no counts in the cards', async () => {
    renderTab('providers');
    await screen.findByText(/Failed to load notification providers/);
    expect(card('Total providers')).not.toHaveTextContent('0');
    expect(card('Errors')).not.toHaveTextContent('0');
    expect(screen.queryByText(/0\/0 active/)).not.toBeInTheDocument();
  });

  it('does not call the channels "Not configured"', async () => {
    renderTab('health');
    await screen.findByText(/Failed to load notification providers/);
    expect(screen.queryByText('Not configured')).not.toBeInTheDocument();
  });
});

describe('the WhatsApp channel', () => {
  // The server has the channel (Twilio) and no alert rule can name it. The page printed "Whatsapp", the id with a
  // capital letter, and let the provider be set up without a word that alerts never use it.
  beforeEach(() => {
    vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [provider({ name: 'On call', provider_type: 'twilio_whatsapp', channel: 'whatsapp' })] } as never);
    vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({
      data: [{ type: 'smtp', name: 'SMTP server', channel: 'email', config_schema: {} }, { type: 'twilio_whatsapp', name: 'Twilio WhatsApp', channel: 'whatsapp', config_schema: {} }],
    } as never);
  });

  it('is written as the service writes it', async () => {
    renderTab('providers');
    expect((await screen.findAllByText('WhatsApp')).length).toBeGreaterThan(0);
    expect(screen.queryByText('Whatsapp')).not.toBeInTheDocument();
  });

  it.each([[/Twilio WhatsApp/, true], [/SMTP/, false]])('the form of %s says that alert rules cannot use it: %s', async (type, said) => {
    const user = renderTab('providers');
    await screen.findByText('On call');
    await user.click(screen.getByRole('button', { name: 'Add provider' }));
    const form = await screen.findByRole('dialog');
    await user.click(await within(form).findByRole('button', { name: type }));
    const next = within(form).queryByRole('button', { name: /^(Next|Continue)$/ });
    if (next) await user.click(next);
    await within(form).findByText('Provider type');
    expect(!!within(form).queryByText(/Alert rules cannot send to WhatsApp yet/)).toBe(said);
  });
});

describe('channel readiness', () => {
  it('is "Unverified" for a channel nobody has checked yet', async () => {
    renderTab('health');
    const box = await readiness();
    expect(await within(box).findByText('Unverified')).toBeInTheDocument();
    expect(within(box).queryByText('Failing')).not.toBeInTheDocument();
  });

  it('is "Failing" when the provider answered with an error', async () => {
    vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [provider({ last_error: 'Connection refused' })] } as never);
    renderTab('health');
    expect(await within(await readiness()).findByText('Failing')).toBeInTheDocument();
  });
});

describe('"Add provider"', () => {
  it('is on the providers tab once, and opens the form with the types by their own names', async () => {
    const user = renderTab('providers');
    await screen.findByText('Ops mail');
    const add = screen.getAllByRole('button', { name: 'Add provider' });
    expect(add).toHaveLength(1);
    expect(screen.queryByRole('link', { name: 'Add provider' })).not.toBeInTheDocument();
    await user.click(add[0]);
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Generic webhook')).toBeInTheDocument();
    expect(within(dialog).queryByText('generic_webhook')).not.toBeInTheDocument();
  });

  it('leads to the providers from the other tabs', async () => {
    renderTab('health');
    expect(await screen.findByRole('link', { name: 'Add provider' })).toHaveAttribute('href', '/notification-providers/providers');
  });
});

describe('the fields of a provider type', { timeout: 20_000 }, () => {
  it('are named by the page, and by the server when the page does not know the name', async () => {
    vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({
      data: [{
        type: 'smtp', name: 'SMTP server', channel: 'email',
        config_schema: { from_email: { type: 'string', label: 'From Email (verified)', required: true }, account_sid: { type: 'string', label: 'Account SID', required: false } },
      }],
    } as never);
    const user = renderTab('providers');
    await screen.findByText('Ops mail');
    await user.click(screen.getByRole('button', { name: 'Add provider' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /SMTP/ }));
    expect(await within(dialog).findByLabelText(/^From email \(verified\)/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Account SID')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: /Add|Create|Save/ }));
    expect(await within(dialog).findByText(/^From email \(verified\) is required/)).toBeInTheDocument();
  });
});

describe('the send limits', { timeout: 20_000 }, () => {
  it('says "No limit" for 0, which the server does not limit, and leaves out the one that is not set', async () => {
    vi.mocked(notificationApi.getProviders).mockResolvedValue({
      data: [provider({ rate_limit_per_hour: 0, rate_limit_per_day: 0 }), provider({ id: 'p-2', name: 'Text messages', rate_limit_per_hour: 20, rate_limit_per_day: 0 })],
    } as never);
    renderTab('providers');
    expect((await screen.findByText('Ops mail')).closest('tr')).toHaveTextContent('No limit');
    expect(screen.getByText('Text messages').closest('tr')).toHaveTextContent('20/h');
    expect(screen.queryByText(/(^|\s)0\/[hd]/)).not.toBeInTheDocument();
  });

  it('keeps a limit when its field is emptied, instead of storing 0', async () => {
    vi.mocked(notificationApi.updateProvider).mockResolvedValue({ data: provider({}) } as never);
    const user = renderTab('providers');
    const row = (await screen.findByText('Ops mail')).closest('tr') as HTMLElement;
    const buttons = within(row).getAllByRole('button');
    await user.click(buttons[buttons.length - 1]);
    await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/0 means no limit/)).toBeInTheDocument();
    await user.clear(within(dialog).getByLabelText('Rate / hour'));
    const name = within(dialog).getByDisplayValue('Ops mail');
    await user.type(name, ' 2');
    await user.click(within(dialog).getByRole('button', { name: /Save|Update/ }));
    await waitFor(() => expect(notificationApi.updateProvider).toHaveBeenCalledTimes(1));
    expect(vi.mocked(notificationApi.updateProvider).mock.calls[0][1]).toMatchObject({ name: 'Ops mail 2', rate_limit_per_hour: 100, rate_limit_per_day: 1000 });
  });
});

describe('an account that is no administrator', () => {
  const before = useAuthStore.getState().user;
  beforeEach(() => {
    // The server refuses it the list itself (notifications.py), so there is no "may only look" here.
    vi.mocked(notificationApi.getProviders).mockRejectedValue(new Error('403'));
    useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, is_org_admin: false, permissions: ['alert:read'] } as unknown as User });
  });
  afterEach(() => { useAuthStore.setState({ user: before }); });

  it.each(['providers', 'health'])('is not offered "Add provider" on the %s tab', async (tab) => {
    renderTab(tab);
    await screen.findByText(/Failed to load notification providers/);
    expect(await screen.findByRole('button', { name: 'Add provider' })).toBeDisabled();
    expect(screen.queryByRole('link', { name: 'Add provider' })).not.toBeInTheDocument();
  });
});

describe('the custom headers of a webhook', { timeout: 20_000 }, () => {
  // The dialog said "Invalid JSON", saved the headers from before the change, and closed.
  it('are not saved while they are not valid', async () => {
    vi.mocked(notificationApi.updateProvider).mockResolvedValue({ data: provider({}) } as never);
    vi.mocked(notificationApi.getProviders).mockResolvedValue({
      data: [provider({ name: 'Hook', provider_type: 'generic_webhook', channel: 'webhook', config_summary: { headers: { 'X-Team': 'net' } } })],
    } as never);
    vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({
      data: [{ type: 'generic_webhook', name: 'Webhook', channel: 'webhook', config_schema: { headers: { type: 'json', label: 'Custom Headers' } } }],
    } as never);
    const user = renderTab('providers');
    await user.click(await screen.findByRole('button', { name: /^More actions/ }));
    await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
    const dialog = await screen.findByRole('dialog');
    const headers = await within(dialog).findByRole('textbox', { name: /headers/i });
    await user.clear(headers);
    await user.type(headers, '{{"X-Team": ');
    const cut = 'Line 1, character 12: the text ends in the middle. The end is missing.';
    expect(within(dialog).getByText(cut)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(headers).toHaveAttribute('aria-invalid', 'true'));
    expect(within(dialog).getAllByText(cut)).toHaveLength(1);
    expect(notificationApi.updateProvider).not.toHaveBeenCalled();
    // A list is JSON and still no set of headers.
    await user.clear(headers);
    await user.type(headers, '[[1]');
    expect(within(dialog).getByText('The text has to begin with { and end with }.')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    expect(notificationApi.updateProvider).not.toHaveBeenCalled();
    await user.clear(headers);
    await user.type(headers, '{{"X-Team": "ops"}');
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(notificationApi.updateProvider).toHaveBeenCalledTimes(1));
    expect(vi.mocked(notificationApi.updateProvider).mock.calls[0][1]).toMatchObject({ config: { headers: { 'X-Team': 'ops' } } });
  });
});

it('says that the provider types could not be read, instead of an empty form', async () => {
  vi.mocked(notificationApi.getProviderTypes).mockRejectedValue(new Error('503'));
  const user = renderTab('providers');
  await screen.findByText('Ops mail');
  await user.click(screen.getByRole('button', { name: 'Add provider' }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText('The provider types could not be loaded.')).toBeInTheDocument();
  expect(within(dialog).getByRole('button', { name: /Try again|Retry/ })).toBeInTheDocument();
});

it('names the provider on its checkbox and its configuration button', async () => {
  renderTab('providers');
  expect(await screen.findByRole('checkbox', { name: 'Select Ops mail' })).toBeInTheDocument();
  renderTab('health');
  const view = await screen.findByRole('button', { name: /^View config.*Ops mail/ });
  expect(view).toHaveAttribute('aria-expanded', 'false');
});
