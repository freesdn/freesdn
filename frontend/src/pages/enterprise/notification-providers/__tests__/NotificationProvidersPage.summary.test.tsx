// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Item 31: the health tab's masked config showed an encrypted webhook URL as the start of its ciphertext
 * ("gAAAAAB…"); it shows the secret mask instead.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';

import NotificationProvidersPage from '../NotificationProvidersPage';
import { notificationApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    notificationApi: { ...actual.notificationApi, getProviders: vi.fn(), getProviderTypes: vi.fn() },
  };
});

const CIPHER = 'gAAAAABnZ3k1Yd0tQx9r8VbL2…';
const provider = {
  id: '3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f', name: 'Ops Slack', provider_type: 'slack', channel: 'slack',
  is_enabled: true, is_default: false, is_verified: true, last_error: null, last_verified_at: null,
  rate_limit_per_hour: 100, rate_limit_per_day: 1000, created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:00:00Z',
  config_summary: { webhook_url: CIPHER, channel: '#netops-alerts' },
};

beforeEach(() => {
  vi.mocked(notificationApi.getProviders).mockResolvedValue({ data: [provider] } as never);
  vi.mocked(notificationApi.getProviderTypes).mockResolvedValue({ data: [] } as never);
});

describe('notification provider config summary', () => {
  it('shows an encrypted webhook URL as the mask, not its ciphertext', async () => {
    const user = userEvent.setup();
    renderWithProviders(
      <Routes><Route path="/notification-providers/:tab" element={<NotificationProvidersPage />} /></Routes>,
      { initialPath: '/notification-providers/health' },
    );
    await user.click(await screen.findByRole('button', { name: /View config/ }));
    expect(await screen.findByText('#netops-alerts')).toBeInTheDocument();
    expect(screen.queryByText(new RegExp('gAAAAA'))).toBeNull();
    expect(screen.getByText('••••••••')).toBeInTheDocument();
  });
});
