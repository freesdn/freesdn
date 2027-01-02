// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SORT row 50 (project decision 2026-12-20, option b): a provider with no organization at the upgrade carries
 * owner_check_pending. The providers page names it and offers Confirm (super administrators only) and Remove
 * (the existing delete).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';

import NotificationProvidersPage from '../NotificationProvidersPage';
import { notificationApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    notificationApi: {
      ...actual.notificationApi,
      getProviders: vi.fn(),
      getProviderTypes: vi.fn(),
      confirmProviderOwner: vi.fn(),
    },
  };
});

const base = {
  provider_type: 'slack', channel: 'slack', is_enabled: true, is_default: false, is_verified: true,
  last_error: undefined, last_verified_at: undefined, rate_limit_per_hour: 100, rate_limit_per_day: 1000,
  created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z', config_summary: {},
};
const flagged = { ...base, id: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d', name: 'Old platform Slack', owner_check_pending: true };
const normal = { ...base, id: '5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b', name: 'Ops Slack', owner_check_pending: false };

const oldUser = useAuthStore.getState().user;
function signInAs(role: 'super_admin' | 'org_admin') {
  useAuthStore.setState({
    user: {
      ...(oldUser ?? {}),
      id: '9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a', email: 'admin@example.com', role,
      organization_id: null, is_active: true, is_superuser: role === 'super_admin',
      is_org_admin: true, mfa_enabled: false, permissions: [], roles: [role],
    } as never,
  });
}

beforeEach(() => {
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [flagged, normal] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [] } as never);
  vi.mocked(notificationApi.confirmProviderOwner).mockResolvedValue({ data: { ...flagged, owner_check_pending: false } } as never);
});
afterEach(() => { useAuthStore.setState({ user: oldUser }); vi.clearAllMocks(); });

const renderPage = () => renderWithProviders(
  <Routes><Route path="/notification-providers/:tab" element={<NotificationProvidersPage />} /></Routes>,
  { initialPath: '/notification-providers/providers' },
);

describe('provider owner check', () => {
  it('lists only the flagged provider and lets a super administrator confirm it', async () => {
    signInAs('super_admin');
    const user = userEvent.setup();
    renderPage();
    const notice = await screen.findByRole('region', { name: '1 provider needs an owner check' });
    expect(within(notice).getByText('Old platform Slack')).toBeInTheDocument();
    expect(within(notice).queryByText('Ops Slack')).toBeNull();
    expect(notice).toHaveTextContent('may have belonged to a deleted one');
    await user.click(within(notice).getByRole('button', { name: 'Confirm Old platform Slack as a platform provider' }));
    expect(notificationApi.confirmProviderOwner).toHaveBeenCalledWith(flagged.id);
  });

  it('hides Confirm from others and offers Remove through the delete dialog', async () => {
    signInAs('org_admin');
    const user = userEvent.setup();
    renderPage();
    const notice = await screen.findByRole('region', { name: '1 provider needs an owner check' });
    expect(within(notice).queryByRole('button', { name: /^Confirm/ })).toBeNull();
    expect(notice).toHaveTextContent('Only a super administrator can confirm a platform provider.');
    await user.click(within(notice).getByRole('button', { name: 'Remove Old platform Slack' }));
    expect(await screen.findByText(/Permanently delete Old platform Slack\?/)).toBeInTheDocument();
  });

  it('shows no notice when nothing is flagged', async () => {
    signInAs('super_admin');
    vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [normal] } as never);
    renderPage();
    expect(await screen.findByText('Ops Slack')).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: /owner check/ })).toBeNull();
  });
});
