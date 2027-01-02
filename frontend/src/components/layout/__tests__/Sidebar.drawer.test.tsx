// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * On a phone the sidebar is a drawer over the page: closed it cannot be reached with Tab, open it takes the focus,
 * keeps it, and Escape closes it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { api } from '@/lib/api';
import { useUIStore } from '@/stores';
import { useSidebarStore } from '@/stores/sidebarStore';
import { useAuthStore } from '@/stores/authStore';
import { makeUser, renderWithProviders } from '@/test-utils';
import { MainLayout } from '../MainLayout';

vi.mock('../../cameras/CameraEventAlerts', () => ({ EventToastContainer: () => null }));

const adapter = api.defaults.adapter;
/** Whether the screen is at least lg wide. */
let wide: boolean;
beforeEach(() => {
  wide = false;
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: wide, media: query, addEventListener: () => {}, removeEventListener: () => {},
  }));
  api.defaults.adapter = async (config) => ({ data: {}, status: 200, statusText: 'OK', headers: {}, config });
  useUIStore.setState({ sidebarMobileOpen: false });
});
afterEach(() => {
  api.defaults.adapter = adapter;
  vi.unstubAllGlobals();
});

const drawer = () => document.querySelector('aside')!;

describe('the sidebar as a drawer', () => {
  it('cannot be reached while it is closed', () => {
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>);
    expect(drawer()).toHaveAttribute('inert');
  });

  it('takes the focus, closes on Escape and gives the focus back', async () => {
    const user = userEvent.setup();
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>);
    const menu = screen.getByRole('button', { name: 'Open menu' });
    await user.click(menu);
    const dialog = await screen.findByRole('dialog', { name: 'Main navigation' });
    expect(dialog).toBe(drawer());
    expect(dialog).not.toHaveAttribute('inert');
    expect(dialog.contains(document.activeElement)).toBe(true);
    // The page behind it is out of reach until it closes.
    expect(menu.closest('[inert]')).not.toBeNull();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(menu).toHaveFocus();
  });

  it('is never narrow, and has no button that makes it narrow', async () => {
    // The button only set the width of the wide screen's sidebar and took room from the menu.
    const user = userEvent.setup();
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>);
    await user.click(screen.getByRole('button', { name: 'Open menu' }));
    const dialog = await screen.findByRole('dialog', { name: 'Main navigation' });
    expect(within(dialog).queryByRole('button', { name: /collapse|expand sidebar/i })).toBeNull();
  });

  it('is as high as what a phone shows, not as the screen without the bars of the browser', () => {
    // With 100vh its last entries, Settings among them, lay under the address bar.
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>);
    expect(drawer()).toHaveClass('h-dvh');
    expect(drawer()).not.toHaveClass('h-screen');
  });

  it('stays a plain part of the page on a wide screen', () => {
    wide = true;
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>);
    expect(drawer()).not.toHaveAttribute('inert');
    expect(drawer()).not.toHaveAttribute('role');
  });

  it('brings the entry of the open page into view, also in a section that was closed', async () => {
    wide = true;
    const seen: string[] = [];
    const scroll = vi.spyOn(Element.prototype, 'scrollIntoView').mockImplementation(function (this: Element) { seen.push(this.textContent ?? ''); });
    useSidebarStore.setState({ sections: { network: false } } as never);
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>, { initialPath: '/devices' });
    await waitFor(() => expect(seen.join()).toContain('Devices'));
    scroll.mockRestore();
  });

  it('marks one entry as the open page', async () => {
    wide = true;
    const before = useAuthStore.getState().user;
    useAuthStore.setState({ user: makeUser({ permissions: ['collector.logs.read'] }) });
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>, { initialPath: '/collector/logs' });
    await waitFor(() => expect([...drawer().querySelectorAll('nav [aria-current="page"]')].map((e) => e.textContent)).toEqual(['Log Explorer']));
    useAuthStore.setState({ user: before });
  });

  it('names the recent pages in the language of today', async () => {
    const recentRoutesV2 = ['/devices', '/controllers', '/sites', '/logs', '/alerts'].map((path) => ({ path, label: 'Vieja' }));
    useSidebarStore.setState({ recentRoutesV2 } as never);
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>, { initialPath: '/about' });
    expect(await screen.findByText('Recent')).toBeInTheDocument();
    expect(screen.queryByText('Vieja')).not.toBeInTheDocument();
  });
});

it('shows the pages of organization admins to them only', async () => {
  wide = true;
  api.defaults.adapter = async (config) => ({ data: { items: [], total: 0 }, status: 200, statusText: 'OK', headers: {}, config });
  const before = useAuthStore.getState().user;
  const names = () => screen.queryAllByRole('link').map((a) => a.getAttribute('href'));
  useSidebarStore.setState((s) => ({ sections: Object.fromEntries(Object.keys(s.sections).map((k) => [k, true])) as typeof s.sections }));
  try {
    useAuthStore.setState({ user: makeUser({ role: 'viewer', is_org_admin: false, is_superuser: false, permissions: ['device:read'] }) });
    renderWithProviders(<MainLayout><p>Page</p></MainLayout>);
    await waitFor(() => expect(names()).toContain('/incidents'));
    for (const page of ['/users', '/security', '/logs', '/webhooks', '/notification-providers', '/credentials', '/roles', '/plugins']) {
      expect(names()).not.toContain(page);
    }
    // Of the settings, only the account page opens for them.
    expect(names()).toContain('/settings/security');
    expect(names()).not.toContain('/settings');
    act(() => useAuthStore.setState({ user: makeUser({ role: 'org_admin', is_org_admin: true, is_superuser: false }) }));
    await waitFor(() => expect(names()).toContain('/users'));
    for (const page of ['/security', '/logs', '/webhooks', '/notification-providers']) expect(names()).toContain(page);
  } finally {
    useAuthStore.setState({ user: before });
  }
});
