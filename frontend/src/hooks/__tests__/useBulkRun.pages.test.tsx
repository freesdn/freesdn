// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A change for several selected rows gave one message per row, and none said which row it was about. With the plugins a
 * failure was even taken away again by the next plugin that went well. There is one message now, with the names.
 */
import type { ReactElement } from 'react';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { ToastProvider } from '@/components/ui/toast';
import { api } from '@/lib/api/client';
import DevicesPage from '@/pages/devices/DevicesPage';
import AlertsPage from '@/pages/alerts/AlertsPage';
import AlertRulesPage from '@/pages/enterprise/alert-rules/AlertRulesPage';
import IncidentsPage from '@/pages/enterprise/incidents/IncidentsPage';
import NotificationProvidersPage from '@/pages/enterprise/notification-providers/NotificationProvidersPage';
import SiteGroupsPage from '@/pages/enterprise/site-groups/SiteGroupsPage';
import ConfigTemplatesPage from '@/pages/enterprise/templates/ConfigTemplatesPage';
import NetworkClientsPage from '@/pages/network/NetworkClientsPage';
import PluginsPage from '@/pages/settings/PluginsPage';
import PBXPage from '@/pages/voip/PBXPage';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 60_000 });
const oldAdapter = api.defaults.adapter;
let writes: string[];
/** Which of the writes are refused, counted from 0. */
let refuses: (n: number) => boolean;

beforeEach(() => {
  writes = [];
  refuses = (n) => n === 0;
  useSiteStore.setState({ selectedSiteId: null });
  useAuthStore.setState({ user: { id: 'u1', is_superuser: true, is_org_admin: true, permissions: ['*'] } as never, isAuthenticated: true });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'get') {
      const reply = (await demoAxiosAdapter(config)) as AxiosResponse;
      // The demo has one plugin installed.
      if (config.url === '/plugins') {
        const list = Array.isArray(reply.data) ? reply.data : reply.data.items ?? reply.data.plugins;
        list.push(...['b', 'c'].map((id) => ({ ...list[0], plugin_id: id, name: `Plugin ${id}` })).slice(0, 3 - list.length));
      }
      return reply;
    }
    const n = writes.push(`${config.method} ${config.url}`) - 1;
    const reply = { config, data: {}, status: 200, statusText: '', headers: {} } as AxiosResponse;
    if (!refuses(n)) return reply;
    throw new AxiosError('refused', 'ERR_BAD_REQUEST', config, null, { ...reply, status: 409, data: { detail: 'It is in use.' } });
  };
});
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

/** Chooses the first rows of the list and presses the button of the bar. */
async function change(page: ReactElement, path: string, route: string, button: RegExp, rows: number) {
  const user = userEvent.setup();
  renderWithProviders(<ToastProvider>{page}</ToastProvider>, { initialPath: path, routePath: route });
  await waitFor(() => expect(screen.getAllByRole('checkbox').length).toBeGreaterThanOrEqual(rows), { timeout: 10_000 });
  const boxes = screen.getAllByRole('checkbox').filter((box) => !/all/i.test(box.getAttribute('aria-label') ?? ''));
  for (const box of boxes.slice(0, rows)) await user.click(box);
  const bar = screen.getAllByRole('button', { name: button });
  await user.click(bar[bar.length - 1]);
  const dialog = screen.queryByRole('alertdialog') ?? screen.queryByRole('dialog');
  if (dialog) {
    const buttons = within(dialog).getAllByRole('button').filter((b) => !/cancel|close/i.test(b.textContent ?? ''));
    await user.click(buttons[buttons.length - 1]);
  }
}

describe.each([
  ['devices', <DevicesPage key="p" />, '/devices/list', '/devices/:tab?', /^Reboot/, 3],
  ['alerts', <AlertsPage key="p" />, '/alerts/rules', '/alerts/:tab?', /^Resolve/, 8],
  ['alert rules', <AlertRulesPage key="p" />, '/alert-rules', '/alert-rules/:tab?', /^Disable/, 3],
  ['incidents', <IncidentsPage key="p" />, '/incidents', '/incidents/:tab?', /^Close/, 3],
  ['notification providers', <NotificationProvidersPage key="p" />, '/notification-providers', '/notification-providers/:tab?', /^Disable/, 3],
  ['site groups', <SiteGroupsPage key="p" />, '/site-groups', '/site-groups/:tab?', /^Delete/, 3],
  ['templates', <ConfigTemplatesPage key="p" />, '/templates', '/templates', /^Duplicate/, 3],
  ['clients', <NetworkClientsPage key="p" />, '/network/clients', '/network/clients', /^Block/, 3],
  ['plugins', <PluginsPage key="p" />, '/plugins', '/plugins', /^Uninstall/, 3],
  ['phone systems', <PBXPage key="p" />, '/voip/pbx', '/voip/pbx', /^Sync/, 2],
] as const)('%s', (_name, page, path, route, button, rows) => {
  it('gives one message that names the row that failed', async () => {
    await change(page, path, route, button, rows);
    const alert = await screen.findByText(/^1 of \d failed$/);
    expect(alert.parentElement).toHaveTextContent(/failed\S.*: It is in use\./);
    expect(writes.length).toBeGreaterThan(1);
  });
});
