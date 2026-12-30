// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The palette as App wires it: useGlobalShortcuts owns Ctrl+K. The palette had a second listener for the same keys, so
 * one press opened and closed it. Its commands name no shortcut that does nothing, and Documentation opens the docs.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useLocation } from 'react-router-dom';

import { useGlobalShortcuts } from '@/hooks/useGlobalShortcuts';
import { api } from '@/lib/api';
import { controllersApi } from '@/lib/api/controllers';
import { useSidebarStore, useUIPaletteStore } from '@/stores/sidebarStore';
import { useAuthStore } from '@/stores/authStore';
import { useModuleStore } from '@/stores/moduleStore';
import { makeUser, renderWithProviders } from '@/test-utils';
import { CommandPalette } from '../CommandPalette';

function Wired() {
  const { commandPaletteOpen, setCommandPaletteOpen, toggleCommandPalette } = useUIPaletteStore();
  useGlobalShortcuts({ onOpenCommandPalette: toggleCommandPalette });
  return <CommandPalette open={commandPaletteOpen} onOpenChange={setCommandPaletteOpen} />;
}

const Where = () => <span data-testid="where">{useLocation().pathname}</span>;

beforeEach(() => useUIPaletteStore.setState({ commandPaletteOpen: false }));

describe('CommandPalette', () => {
  it('finds the pages of a module once the modules are read, without a change of page first', async () => {
    useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
    useModuleStore.setState({ enabledModules: [] });
    useUIPaletteStore.setState({ commandPaletteOpen: true });
    renderWithProviders(<Wired />);
    await screen.findByRole('dialog');
    expect(screen.queryByRole('option', { name: 'AI Assistant' })).not.toBeInTheDocument();
    act(() => useModuleStore.setState({ enabledModules: ['ai'] }));
    expect(await screen.findByRole('option', { name: 'AI Assistant' })).toBeInTheDocument();
  });

  it('opens on Ctrl+K and closes on the next one', async () => {
    const user = userEvent.setup();
    renderWithProviders(<Wired />);
    await user.keyboard('{Control>}k{/Control}');
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    await user.keyboard('{Control>}k{/Control}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('starts the next search empty after Escape', async () => {
    const user = userEvent.setup();
    renderWithProviders(<Wired />);
    await user.keyboard('{Control>}k{/Control}');
    await screen.findByRole('dialog');
    await user.keyboard('switch');
    expect(screen.getByRole('combobox')).toHaveValue('switch');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await user.keyboard('{Control>}k{/Control}');
    expect(await screen.findByRole('combobox')).toHaveValue('');
  });

  it('shows no shortcut for syncing, because there is none', async () => {
    renderWithProviders(<CommandPalette open onOpenChange={() => {}} />);
    expect((await screen.findByText('Sync all controllers')).parentElement?.textContent).toBe('Sync all controllers');
  });

  it('opens the documentation site', async () => {
    const user = userEvent.setup();
    const open = vi.spyOn(window, 'open').mockReturnValue(null);
    renderWithProviders(<CommandPalette open onOpenChange={() => {}} />);
    await user.click(await screen.findByText('View documentation'));
    expect(open).toHaveBeenCalledWith('https://docs.freesdn.org', '_blank', 'noopener,noreferrer');
    open.mockRestore();
  });

  it('syncs every controller, also those past the first page', async () => {
    const user = userEvent.setup();
    const all = Array.from({ length: 101 }, (_, i) => ({ id: `c-${i}` }));
    const list = vi.spyOn(api, 'get').mockImplementation(async (_url, config) => {
      const { per_page = 25, page = 1 } = (config?.params ?? {}) as { per_page?: number; page?: number };
      expect(config?.params).toMatchObject({ is_active: true });
      return { data: { items: all.slice((page - 1) * per_page, page * per_page), total: all.length } };
    });
    const sync = vi.spyOn(controllersApi, 'sync').mockResolvedValue({ data: {} } as never);
    renderWithProviders(<CommandPalette open onOpenChange={() => {}} />);
    await user.click(await screen.findByText('Sync all controllers'));
    await waitFor(() => expect(sync).toHaveBeenCalledTimes(101));
    list.mockRestore();
    sync.mockRestore();
  });

  it('names a recent page in the language of today, not of the visit', async () => {
    useSidebarStore.setState({ recentRoutesV2: [{ path: '/devices', label: 'Dispositivos' }] } as never);
    renderWithProviders(<CommandPalette open onOpenChange={() => {}} />, { initialPath: '/logs' });
    await screen.findByText('Recent');
    expect(screen.queryByText('Dispositivos')).not.toBeInTheDocument();
    expect(screen.getAllByText('Devices').length).toBeGreaterThan(1);
  });
});

it('finds the settings, which only the footer of the sidebar has', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  try {
    for (const [permissions, page] of [[['settings:read'], '/settings'], [['device:read'], '/settings/security']] as const) {
      useAuthStore.setState({ user: makeUser({ role: 'viewer', is_org_admin: false, is_superuser: false, permissions: [...permissions] }) });
      const { unmount } = renderWithProviders(<><CommandPalette open onOpenChange={() => {}} /><Where /></>);
      await user.type(await screen.findByRole('combobox'), 'settings');
      await user.click(await screen.findByRole('option', { name: 'Settings' }));
      expect(screen.getByTestId('where').textContent).toBe(page);
      unmount();
    }
  } finally {
    useAuthStore.setState({ user: before });
  }
});

it('offers the pages of organization admins to them only', async () => {
  const before = useAuthStore.getState().user;
  try {
    useAuthStore.setState({ user: makeUser({ role: 'viewer', is_org_admin: false, is_superuser: false, permissions: ['device:read'] }) });
    renderWithProviders(<CommandPalette open onOpenChange={() => {}} />);
    expect(await screen.findByText('Incidents')).toBeInTheDocument();
    expect(screen.queryByText('System Logs')).not.toBeInTheDocument();
    expect(screen.queryByText('Sync all controllers')).not.toBeInTheDocument();
    act(() => useAuthStore.setState({ user: makeUser({ role: 'org_admin', is_org_admin: true, is_superuser: false }) }));
    expect(await screen.findByText('System Logs')).toBeInTheDocument();
  } finally {
    useAuthStore.setState({ user: before });
  }
});
