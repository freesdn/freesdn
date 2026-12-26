// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Checking a provider. The server answers a check that failed with 200 and success: false, and it stores what a check
 * or a test found on the provider, so the list is read again after both.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';

import NotificationProvidersPage from '../NotificationProvidersPage';
import { notificationApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return { ...actual, notificationApi: { ...actual.notificationApi, getProviders: vi.fn(), getProviderTypes: vi.fn(), verifyProvider: vi.fn(), testProvider: vi.fn() } };
});

const provider = (over: Record<string, unknown> = {}) => ({
  id: 'p-1', name: 'Ops mail', provider_type: 'smtp', channel: 'email', is_enabled: true, is_default: true, is_verified: false,
  last_error: null, last_verified_at: null, rate_limit_per_hour: 100, rate_limit_per_day: 1000,
  created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z', config_summary: {}, ...over,
});
const chat = (over: Record<string, unknown> = {}) => provider({ id: 'p-2', name: 'Night shift', provider_type: 'teams_webhook', channel: 'teams', ...over });
const show = (...list: unknown[]) => vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: list } as never);
const answer = (success: boolean, message: string) => ({ data: { success, message } }) as never;

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  show(provider());
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({
    data: [{ type: 'smtp', name: 'SMTP server', channel: 'email', config_schema: {} }, { type: 'teams_webhook', name: 'Teams', channel: 'teams', config_schema: {} }],
  } as never);
});

function renderTab(tab: string, query = '') {
  const user = userEvent.setup();
  window.history.replaceState(null, '', `/notification-providers/${tab}${query}`);
  renderWithProviders(
    <Routes><Route path="/notification-providers/:tab" element={<NotificationProvidersPage />} /></Routes>,
    { initialPath: `/notification-providers/${tab}${query}` },
  );
  return user;
}

describe('"Verify connection"', () => {
  async function verify() {
    const user = renderTab('providers');
    await user.click(await screen.findByRole('button', { name: /^More actions/ }));
    await user.click(await screen.findByRole('menuitem', { name: 'Verify connection' }));
  }

  it('says why a check failed', async () => {
    vi.mocked(notificationApi.verifyProvider).mockResolvedValue(answer(false, 'Connection to mail.example.test timed out'));
    await verify();
    expect(await screen.findByText('Provider verification failed')).toBeInTheDocument();
    expect(screen.getByText(/Connection to mail\.example\.test timed out/)).toBeInTheDocument();
  });

  it('says that a check succeeded', async () => {
    vi.mocked(notificationApi.verifyProvider).mockResolvedValue(answer(true, 'ok'));
    await verify();
    expect(await screen.findByText('Provider verified')).toBeInTheDocument();
  });
});

describe('verifying the selected providers', () => {
  it('says in one message which failed and why', async () => {
    show(provider(), chat());
    vi.mocked(notificationApi.verifyProvider).mockImplementation(((id: string) => Promise.resolve(id === 'p-1' ? answer(true, 'ok') : answer(false, 'The webhook answered 404'))) as never);
    const user = renderTab('providers');
    await screen.findAllByText('Night shift');
    for (const box of screen.getAllByRole('checkbox').slice(1)) await user.click(box);
    await user.click(await screen.findByRole('button', { name: 'Verify' }));
    expect(await screen.findByText('Night shift: The webhook answered 404')).toBeInTheDocument();
    expect(screen.getByText('1 of 2 failed')).toBeInTheDocument();
  });

  it('is not offered when only switched-off providers are selected', async () => {
    show(provider({ is_enabled: false }));
    const user = renderTab('providers');
    await screen.findAllByText('Ops mail');
    await user.click(screen.getAllByRole('checkbox')[1]);
    expect(await screen.findByRole('button', { name: 'Verify' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Disable' })).toBeDisabled();
  });
});

it('gives the whole last error of a provider', async () => {
  const why = 'Login refused by mail.example.test: 535 5.7.8 Username and password not accepted';
  show(provider({ last_error: why }));
  renderTab('providers');
  expect(await screen.findByTitle(why)).toBeInTheDocument();
});

it('finds a provider by the channel and the type it shows', async () => {
  show(provider(), chat());
  const user = renderTab('providers');
  await screen.findAllByText('Ops mail');
  await user.type(screen.getByRole('textbox'), 'microsoft teams');
  await waitFor(() => expect(screen.queryByText('Ops mail')).not.toBeInTheDocument());
  expect(screen.getByText('Night shift')).toBeInTheDocument();
});

describe('a test message', () => {
  it('is followed by a new read of the providers', async () => {
    vi.mocked(notificationApi.testProvider).mockResolvedValue(answer(false, 'refused'));
    const user = renderTab('testing', '?provider=p-1');
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Provider' })).toHaveTextContent('Ops mail'));
    await user.type(screen.getAllByRole('textbox', { name: 'Recipient' })[0], 'ops@example.test');
    const reads = vi.mocked(notificationApi.getProviders).mock.calls.length;
    await user.click(screen.getByRole('button', { name: 'Send test' }));
    await waitFor(() => expect(notificationApi.testProvider).toHaveBeenCalledWith('p-1', 'ops@example.test'));
    await waitFor(() => expect(vi.mocked(notificationApi.getProviders).mock.calls.length).toBeGreaterThan(reads));
  });

  it('names the provider it was opened for, also one that is switched off', async () => {
    show(provider({ is_enabled: false }), chat());
    renderTab('testing', '?provider=p-1');
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Provider' })).toHaveTextContent('Ops mail'));
  });

  it('to a whole channel names the channel as the list does', async () => {
    show(chat());
    const user = renderTab('testing');
    await user.click(await screen.findByRole('combobox', { name: 'Channel' }));
    await user.click(await screen.findByRole('option', { name: /Teams/ }));
    expect(screen.getByRole('button', { name: 'Test all Teams providers' })).toBeInTheDocument();
  });
});
