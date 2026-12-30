// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The account dialogs offer only what the server does (no self-delete, an email change for administrators that ends the
 * session), and the notification bell can be used from the keyboard, keeps the pages it loaded and clears them all.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { fillIn, renderWithProviders } from '@/test-utils';
import { TopBar } from '../TopBar';

const mocks = vi.hoisted(() => ({
  user: {} as Record<string, unknown>,
  logout: vi.fn(async () => undefined),
  patch: vi.fn(async () => ({ data: {} })),
  post: vi.fn(async () => ({ data: {} })),
  list: vi.fn(),
  mark: vi.fn(),
}));

vi.mock('../../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../../lib/api')>('../../../lib/api');
  return {
    ...actual,
    api: { get: vi.fn(async () => ({ data: {} })), patch: mocks.patch, post: mocks.post },
    notificationApi: {
      getInAppNotifications: mocks.list,
      getUnreadCount: vi.fn(async () => ({ data: { total: 0 } })),
      markNotifications: mocks.mark,
      markAllAsRead: vi.fn(async () => ({ data: { marked: 0 } })),
    },
  };
});
vi.mock('../../../stores/authStore', () => ({
  useAuthStore: () => ({ user: mocks.user, logout: mocks.logout, isAuthenticated: false, hasPermission: () => true }),
}));

let rows: { id: string; title: string; severity: string; read?: boolean }[];
beforeEach(() => {
  vi.clearAllMocks();
  mocks.user = { id: 'u1', first_name: 'Ada', last_name: 'B', email: 'ada@example.com', is_org_admin: true, permissions: [] };
  rows = [];
  mocks.list.mockImplementation(async (_unread: boolean, limit: number, offset: number) => ({
    data: {
      items: rows.slice(offset, offset + limit).map((r) => ({
        ...r, body: 'text', category: 'system', action_url: null, read: r.read ?? false, created_at: new Date().toISOString(),
      })),
      total: rows.length, limit, offset, unread_count: rows.length,
    },
  }));
  mocks.mark.mockImplementation(async (ids: string[]) => {
    rows = rows.filter((r) => !ids.includes(r.id));
    return { data: { marked: ids.length } };
  });
});

const openProfile = async () => {
  const user = userEvent.setup();
  const view = renderWithProviders(<TopBar connectionStatus="online" />);
  await user.click(screen.getByRole('button', { name: 'User menu' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Profile' }));
  return { user, view, dialog: await screen.findByRole('dialog') };
};

describe('the account dialogs', () => {
  it('do not offer to delete the own account: the server always refuses that', async () => {
    const { dialog } = await openProfile();
    expect(within(dialog).queryByRole('button', { name: /delete/i })).not.toBeInTheDocument();
  });

  it('offer an email change only to those who may change users', async () => {
    mocks.user = { ...mocks.user, is_org_admin: false };
    const { dialog } = await openProfile();
    expect(within(dialog).queryByRole('button', { name: 'Change' })).not.toBeInTheDocument();
  });

  it('say that a new email takes effect at once and signs out, and then do so', async () => {
    const { user, dialog } = await openProfile();
    await user.click(within(dialog).getByRole('button', { name: 'Change' }));
    const email = await screen.findByRole('dialog', { name: 'Change email address' });
    expect(email).not.toHaveTextContent(/verify/i);
    expect(email).toHaveTextContent(/signs you out/i);
    await fillIn(user, within(email).getByLabelText('New email'), 'ada@example.org');
    await user.click(within(email).getByRole('button', { name: 'Update email' }));
    await waitFor(() => expect(mocks.patch).toHaveBeenCalledWith('/users/u1', { email: 'ada@example.org' }));
    expect(email).not.toHaveTextContent(/verify/i);
    await waitFor(() => expect(mocks.logout).toHaveBeenCalled(), { timeout: 8000 });
  }, 15000);

  it('say that a new password signs out and revokes the API keys, and then sign out', async () => {
    const user = userEvent.setup();
    renderWithProviders(<TopBar connectionStatus="online" />);
    await user.click(screen.getByRole('button', { name: 'User menu' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Change password' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent(/signs you out/i);
    expect(dialog).toHaveTextContent(/API keys/i);
    await fillIn(user, within(dialog).getByLabelText('Current password'), 'old-password');
    await fillIn(user, within(dialog).getByLabelText('New password'), 'New-password-1');
    await fillIn(user, within(dialog).getByLabelText('Confirm new password'), 'New-password-1');
    await user.click(within(dialog).getByRole('button', { name: 'Change password' }));
    await waitFor(() => expect(mocks.logout).toHaveBeenCalled(), { timeout: 8000 });
  }, 15000);

  it('close when a link in them is followed', async () => {
    const { user, dialog } = await openProfile();
    await user.click(within(dialog).getByRole('link'));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });
});

describe('the notification bell', () => {
  const fill = (n: number) => { rows = Array.from({ length: n }, (_, i) => ({ id: `n-${i}`, title: `Note ${i}`, severity: 'info' })); };
  const openBell = async () => {
    const user = userEvent.setup();
    renderWithProviders(<TopBar connectionStatus="online" />);
    const bell = await screen.findByRole('button', { name: /^Notifications/ });
    bell.focus();
    await user.keyboard('{Enter}');
    return user;
  };

  it('reaches a notification with the Tab key', async () => {
    fill(2);
    const user = await openBell();
    const row = (await screen.findByText('Note 0')).closest('[tabindex="0"]') as HTMLElement;
    for (let i = 0; i < 12 && document.activeElement !== row; i++) await user.tab();
    expect(row).toHaveFocus();
  });

  it('keeps the first page when more are loaded', async () => {
    fill(30);
    const user = await openBell();
    await user.click(await screen.findByRole('button', { name: 'Load more' }));
    expect(await screen.findByText('Note 25')).toBeInTheDocument();
    expect(screen.getByText('Note 0')).toBeInTheDocument();
  });

  it('clears all of them, not only the loaded ones', async () => {
    fill(230);
    const user = await openBell();
    await user.click(await screen.findByRole('button', { name: 'Clear all' }));
    await waitFor(() => expect(rows).toHaveLength(0));
    for (const [ids] of mocks.mark.mock.calls) expect(ids.length).toBeLessThanOrEqual(200);
  });

  it('stops when the server dismisses nothing although it says so', async () => {
    fill(3);
    mocks.mark.mockImplementation((ids: string[]) => Promise.resolve({ data: { marked: ids.length } }));
    const user = await openBell();
    await user.click(await screen.findByRole('button', { name: 'Clear all' }));
    await waitFor(() => expect(mocks.mark).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 200));
    expect(mocks.mark).toHaveBeenCalledTimes(1);
  });

  it('says that the list could not be read instead of "No notifications"', async () => {
    mocks.list.mockRejectedValue(new Error('down'));
    await openBell();
    expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.queryByText('No notifications')).not.toBeInTheDocument();
  });

  it('says in words what the dots say by colour, and names the notification that "dismiss" removes', async () => {
    rows = [{ id: 'e', title: 'Backup failed', severity: 'error', read: false }, { id: 'r', title: 'Port up', severity: 'info', read: true }];
    await openBell();
    const row = async (title: string) => (await screen.findByText(title)).closest('[tabindex="0"]')!;
    expect(await row('Backup failed')).toHaveTextContent('Error, unread');
    expect(await row('Port up')).toHaveTextContent('Info');
    expect(await row('Port up')).not.toHaveTextContent('unread');
    expect(screen.getByRole('button', { name: 'Dismiss notification: Backup failed' })).toBeInTheDocument();
  });

  it('marks the severities the server sends', async () => {
    rows = [{ id: 'e', title: 'Failed', severity: 'error' }, { id: 'w', title: 'Warned', severity: 'warning' }];
    await openBell();
    const icon = async (title: string) => (await screen.findByText(title)).closest('[tabindex="0"]')!.querySelector('svg')!;
    expect(await icon('Failed')).toHaveClass('text-destructive');
    expect(await icon('Warned')).toHaveClass('text-warning');
  });
});

it('moves between the two notification lists with the arrow keys', async () => {
  rows = [{ id: 'n1', title: 'Camera offline', severity: 'warning' }];
  const user = userEvent.setup();
  renderWithProviders(<TopBar connectionStatus="online" />);
  await user.click(screen.getByRole('button', { name: /^Notifications/ }));
  const active = await screen.findByRole('tab', { name: 'Active' });
  const archive = screen.getByRole('tab', { name: 'Archive' });
  expect(archive).toHaveAttribute('tabindex', '-1');
  active.focus();
  await user.keyboard('{ArrowRight}');
  expect(archive).toHaveFocus();
  expect(archive).toHaveAttribute('aria-selected', 'true');
  expect(screen.getByRole('tabpanel')).toHaveAccessibleName('Archive');
  await user.keyboard('{Home}');
  expect(active).toHaveFocus();
  expect(screen.getByRole('tabpanel')).toHaveAccessibleName('Active');
});
