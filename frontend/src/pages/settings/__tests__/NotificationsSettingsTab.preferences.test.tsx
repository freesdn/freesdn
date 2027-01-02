// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The stored preferences act on one thing, the emailed SLA report: whether it is sent, and the hours (UTC) it waits
 * for. The page offers those two, saves the rest of the stored record untouched, and never saves over a failed read.
 */
import { beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { notificationApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { NotificationsSettingsTab } from '../NotificationsSettingsTab';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  notificationApi: { getPreferences: vi.fn(), updatePreferences: vi.fn(), getProviders: vi.fn(async () => ({ data: [] })) },
}));
const api = notificationApi as unknown as Record<'getPreferences' | 'updatePreferences', Mock>;

const MUTED = { device: { muted_until: null, muted: true } };
const stored = (over: object = {}) => ({
  data: { enabled_channels: ['email', 'teams', 'in_app'], quiet_hours: { start: 22, end: 7 }, category_settings: MUTED, ...over },
});
const email = () => screen.findByRole('switch', { name: /sla report/i });
const save = () => screen.queryByRole('button', { name: 'Save preferences' });
const saved = async () => {
  await userEvent.click(save()!);
  await waitFor(() => expect(api.updatePreferences).toHaveBeenCalled());
  return api.updatePreferences.mock.calls[0][0];
};

beforeEach(() => {
  api.getPreferences.mockReset().mockResolvedValue(stored());
  api.updatePreferences.mockReset().mockResolvedValue({ data: { status: 'updated' } });
});

describe('notification preferences', () => {
  it('offers only what has an effect, and says the hours are UTC', async () => {
    renderWithProviders(<NotificationsSettingsTab />);
    expect(await email()).toBeChecked();
    expect(screen.getAllByRole('switch')).toHaveLength(2);
    expect(screen.getByRole('combobox', { name: /start.*utc/i })).toHaveTextContent('22:00');
    expect(screen.getByRole('combobox', { name: /end.*utc/i })).toHaveTextContent('07:00');
    expect(screen.queryByText(/critical alerts|digest|threshold|bypass/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: /time ?zone/i })).not.toBeInTheDocument();
  });

  it("says what the hours are on the reader's own clock", async () => {
    const tz = process.env.TZ;
    process.env.TZ = 'Asia/Kathmandu';
    try {
      renderWithProviders(<NotificationsSettingsTab />);
      expect(await screen.findByText(/^In your time zone, Asia\/Kathmandu, that is 0?3:45\sAM to 12:45\sPM today\.$/)).toBeInTheDocument();
    } finally {
      if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz;
    }
  });

  it('keeps the other stored channels and the mutes when it saves', async () => {
    renderWithProviders(<NotificationsSettingsTab />);
    await userEvent.click(await email());
    expect(await saved()).toEqual({
      enabled_channels: ['teams', 'in_app'], quiet_hours_start: 22, quiet_hours_end: 7, category_settings: MUTED,
    });
  });

  it('never sends an empty channel list, which the server stores as every channel', async () => {
    api.getPreferences.mockResolvedValue(stored({ enabled_channels: ['email'], quiet_hours: null }));
    renderWithProviders(<NotificationsSettingsTab />);
    await userEvent.click(await email());
    const body = await saved();
    expect(body.enabled_channels).not.toContain('email');
    expect(body.enabled_channels).not.toHaveLength(0);
    expect(body).toMatchObject({ quiet_hours_start: null, quiet_hours_end: null });
  });

  it('after a failed read shows the failure and a retry, not the defaults, and offers no Save', async () => {
    api.getPreferences.mockRejectedValueOnce({ response: { status: 503, data: {} } });
    renderWithProviders(<NotificationsSettingsTab />);
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByRole('switch')).not.toBeInTheDocument();
    expect(save()).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /retry|try again/i }));
    expect(await email()).toBeChecked();
  });
});

describe('delivery providers', () => {
  it('counts none only when the list was read', async () => {
    useAuthStore.setState({ user: { id: 'u', organization_id: 'o1', is_org_admin: true, permissions: [] } as unknown as User });
    const providers = notificationApi.getProviders as unknown as Mock;
    let answer = (_: unknown) => {};
    providers.mockReturnValueOnce(new Promise((_resolve, reject) => { answer = reject; }));
    renderWithProviders(<NotificationsSettingsTab />);
    await email();
    expect(screen.getByText('Delivery providers')).toBeInTheDocument();
    expect(screen.queryByText(/0 configured/)).not.toBeInTheDocument();
    answer({ response: { status: 503, data: {} } });
    await userEvent.click(await screen.findByRole('button', { name: /retry|try again/i }));
    expect(await screen.findByText(/0 configured/)).toBeInTheDocument();
  });
});
