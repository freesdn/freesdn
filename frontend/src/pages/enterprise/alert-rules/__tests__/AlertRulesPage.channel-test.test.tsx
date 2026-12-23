// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Test on the Channels tab: the API answers 200 with `success: false` when the provider's check
 * fails. That reply is a failure and says why; it was shown as "Provider verified".
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertRulesPage from '../AlertRulesPage';
import { alertRulesApi, notificationApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  alertRulesApi: { getStats: vi.fn(), listRules: vi.fn(), listAlerts: vi.fn() },
  notificationApi: { getProviders: vi.fn(), getProviderTypes: vi.fn(), verifyProvider: vi.fn() },
}));

const provider = {
  id: 'np-1', name: 'NOC mail', provider_type: 'smtp', channel: 'email', is_enabled: true, is_default: false,
};

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  vi.mocked(alertRulesApi.getStats).mockResolvedValue({
    data: { total_rules: 0, active_rules: 0, firing_alerts: 0, critical_firing: 0, alerts_last_24h: 0 },
  } as never);
  vi.mocked(alertRulesApi.listRules).mockResolvedValue({ data: { rules: [], total: 0 } } as never);
  vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({ data: { alerts: [], total: 0 } } as never);
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [provider] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [] } as never);
});

async function test(reply: unknown) {
  vi.mocked(notificationApi.verifyProvider).mockResolvedValue({ data: reply } as never);
  const user = userEvent.setup();
  renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules/channels', routePath: '/alert-rules/:tab?' });
  await user.click(await screen.findByRole('button', { name: 'Test' }));
  await waitFor(() => expect(notificationApi.verifyProvider).toHaveBeenCalledWith('np-1'));
}

describe('AlertRulesPage channel test', () => {
  it('shows a check that failed as a failure, with the reason', async () => {
    await test({ success: false, message: 'Authentication refused by the mail server' });
    expect(await screen.findByText('Authentication refused by the mail server')).toBeInTheDocument();
    expect(screen.getByText('Verification failed')).toBeInTheDocument();
    expect(screen.queryByText('Provider verified')).not.toBeInTheDocument();
  });

  it('says verified when the check passed', async () => {
    await test({ success: true, message: 'ok' });
    expect(await screen.findByText('Provider verified')).toBeInTheDocument();
  });
});

/** E547: the default provider of a channel sends, the others only when it fails. */
describe('AlertRulesPage channel providers', () => {
  const show = async (providers: unknown[]) => {
    vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: providers } as never);
    renderWithProviders(<AlertRulesPage />, { initialPath: '/alert-rules/channels', routePath: '/alert-rules/:tab?' });
    await screen.findByText('NOC mail');
  };
  const backup = { ...provider, id: 'np-0', name: 'Mailgun', provider_type: 'mailgun' };

  it('says which provider sends and lists it first', async () => {
    await show([{ ...backup, send_order: 2 }, { ...provider, is_default: true, send_order: 1 }]);
    const first = screen.getByText('NOC mail');
    const second = screen.getByText('Mailgun');
    expect(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByText('Sends')).toBeInTheDocument();
    expect(screen.getByText('Backup, sends only when the default fails')).toBeInTheDocument();
    expect(screen.getByText(/they send only when it fails, so nobody gets a message twice/)).toBeInTheDocument();
  });

  it('says nothing of it when the server does not send the order', async () => {
    await show([backup, provider]);
    expect(screen.queryByText('Sends')).toBeNull();
    expect(screen.queryByText(/nobody gets a message twice/)).toBeNull();
  });
});
