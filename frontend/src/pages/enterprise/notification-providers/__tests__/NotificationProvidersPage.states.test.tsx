// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the page says about the providers: a list that could not be read has no counts and no "Not configured"
 * channels, a provider nobody has verified yet is not failing, and "Add provider" is there once and works.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';

import NotificationProvidersPage from '../NotificationProvidersPage';
import { notificationApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, notificationApi: { ...actual.notificationApi, getProviders: vi.fn(), getProviderTypes: vi.fn() } };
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
