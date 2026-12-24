// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The dashboard says only what was read. A failed read showed "Sites 0" and "Devices 0/0" and left widgets loading
 * for ever; "Controllers N, Connected" counted those that are down; System status drew a disk nobody measures;
 * removing the last widget brought back all seven; Refresh reloaded one of nine reads; an org admin read a green 0 for
 * the failed logins and IP blocks the server withholds.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { enterpriseAnalytics } from '@/demo/fixtures';
import { demoIds } from '@/demo/identity';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useDashboardLayoutStore } from '@/stores/dashboardLayoutStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import DashboardPage from '../DashboardPage';

vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
const firstLayout = useDashboardLayoutStore.getInitialState().enabledWidgets;
let failing: RegExp | null;
let analytics: Record<string, unknown> | null;
let summary: Record<string, unknown> | null;
let reads: string[];

beforeEach(() => {
  failing = null;
  analytics = null;
  summary = null;
  reads = [];
  useSiteStore.setState({ selectedSiteId: null });
  useDashboardLayoutStore.setState({ enabledWidgets: firstLayout, isCustomizing: false });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    reads.push(String(config.url));
    if (failing?.test(String(config.url))) throw new Error('503');
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (summary && String(config.url).endsWith('/dashboard/summary')) return { ...res, data: { ...res.data, ...summary } };
    return analytics && String(config.url).includes('/dashboard/enterprise') ? { ...res, data: analytics } : res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

const show = (...ids: string[]) => useDashboardLayoutStore.setState({ enabledWidgets: ids });
const card = (title: string) => screen.getByText(title, { selector: 'p' }).parentElement as HTMLElement;

it('shows no numbers and no quiet widgets after failed reads', async () => {
  failing = /\/analytics\/|\/enterprise\/health|\/cameras|\/health/;
  show('device-status', 'activity', 'system-status', 'top-cpu', 'incidents', 'site-health');
  const { container } = renderWithProviders(<DashboardPage />);
  await waitFor(() => expect(screen.getAllByText('Could not load this data.')).toHaveLength(6));
  for (const title of ['Sites', 'Controllers', 'Devices', 'Cameras']) {
    expect(within(card(title)).getByText('-')).toBeInTheDocument();
  }
  expect(screen.queryByText('No recent activity')).not.toBeInTheDocument();
  expect(container.querySelector('.animate-pulse')).toBeNull();
}, 15_000);

it('counts the controllers that are connected', async () => {
  analytics = {
    ...enterpriseAnalytics,
    controllers: [
      { id: '1', name: 'a', status: 'connected' }, { id: '2', name: 'b', status: 'disconnected' }, { id: '3', name: 'c', status: 'error' },
    ],
  };
  renderWithProviders(<DashboardPage />);
  await waitFor(() => expect(within(card('Controllers')).getByText('1/3')).toBeInTheDocument());
}, 15_000);

it('names the averages as those of the devices and draws no disk', async () => {
  show('system-status');
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('Average across devices')).toBeInTheDocument();
  expect(screen.queryByText('Disk')).not.toBeInTheDocument();
}, 15_000);

it('draws no average when no device reports its load', async () => {
  analytics = {
    ...enterpriseAnalytics,
    fleet: { ...enterpriseAnalytics.fleet, avg_cpu: 0, avg_memory: 0 },
    top_devices_cpu: [], top_devices_memory: [],
  };
  show('system-status');
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('API server')).toBeInTheDocument();
  expect(screen.queryByText('0%')).not.toBeInTheDocument();
}, 15_000);

it('draws no average the server does not know (null)', async () => {
  analytics = { ...enterpriseAnalytics, fleet: { ...enterpriseAnalytics.fleet, avg_cpu: null, avg_memory: null } };
  show('system-status');
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('API server')).toBeInTheDocument();
  expect(screen.queryByText('0%')).not.toBeInTheDocument();
}, 15_000);

it.each([
  ['an org admin, 0', false, 0, '-'],
  ['an org admin, null', false, null, '-'],
  ['a platform admin, a number', true, 12, '12'],
])('failed logins and IP blocks for %s', async (_who, is_superuser, sent, shown) => {
  useAuthStore.setState({ user: { id: 'u', email: 'a@example.com', is_superuser, permissions: [] } as unknown as User });
  analytics = { ...enterpriseAnalytics, security: { ...enterpriseAnalytics.security, failed_logins_window: sent, active_ip_blocks: sent } };
  show('security-posture');
  renderWithProviders(<DashboardPage />);
  for (const title of ['Failed logins', 'IP blocks']) {
    const tile = (await screen.findByText(title)).parentElement as HTMLElement;
    expect(within(tile).getByText(shown)).toBeInTheDocument();
  }
  expect(screen.queryAllByText(/platform admins only/)).toHaveLength(is_superuser ? 0 : 1);
}, 15_000);

it('shows no 0 for anomalies and security events the server could not count', async () => {
  analytics = { ...enterpriseAnalytics, security: { ...enterpriseAnalytics.security, unresolved_anomalies: null, total_security_events: null } };
  show('security-posture');
  renderWithProviders(<DashboardPage />);
  for (const title of ['Anomalies', 'Sec. events']) {
    const tile = (await screen.findByText(title)).parentElement as HTMLElement;
    expect(within(tile).getByText('-')).toBeInTheDocument();
  }
}, 15_000);

it('starts with the default widgets, and stays empty when the last one is removed', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('Device status')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Customize' }));
  for (let left = screen.getAllByRole('button', { name: /^Remove .* widget$/ }).length; left > 0; left -= 1) {
    await user.click(screen.getAllByRole('button', { name: /^Remove .* widget$/ })[0]);
  }
  expect(await screen.findByText('Your dashboard is empty')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Restore default layout' }));
  expect(await screen.findByText('Device status')).toBeInTheDocument();
}, 30_000);

it('reloads every number of the page on Refresh', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DashboardPage />);
  await waitFor(() => expect(within(card('Controllers')).getByText(/^[1-9]/)).toBeInTheDocument());
  reads = [];
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  await waitFor(() => {
    for (const part of ['/dashboard/summary', '/dashboard/enterprise', '/analytics/alerts', '/alert-rules/alerts', '/health', '/cameras', '/sites', '/health/organization']) {
      expect(reads.some((url) => url.includes(part)), part).toBe(true);
    }
  });
}, 15_000);

it('says it of every such widget for an older server, which names none', async () => {
  analytics = { ...enterpriseAnalytics };
  show('security-posture', 'audit-activity', 'incidents', 'top-ssids');
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  renderWithProviders(<DashboardPage />);
  await waitFor(() => expect(screen.getAllByText('All sites, not only the selected one')).toHaveLength(3));
}, 15_000);

it('says so only under the widgets the server names', async () => {
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  analytics = { ...enterpriseAnalytics, organization_wide: ['security.unresolved_anomalies', 'security.total_security_events'] };
  show('security-posture', 'audit-activity', 'incidents');
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('All sites, not only the selected one')).toBeInTheDocument();
  expect(screen.getAllByText('All sites, not only the selected one')).toHaveLength(1);
}, 15_000);

it('needs no such line when all sites are shown', async () => {
  show('incidents');
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('View all incidents')).toBeInTheDocument();
  expect(screen.queryByText('All sites, not only the selected one')).not.toBeInTheDocument();
}, 15_000);

it('colours a failed audit event as a failure and the busiest network as no problem', async () => {
  analytics = { ...enterpriseAnalytics, audit: { total_events: 12, by_level: { success: 11, failure: 1 }, by_source: {} } };
  show('audit-activity', 'top-ssids');
  const { container } = renderWithProviders(<DashboardPage />);
  const failure = await screen.findByText('Failure');
  const row = failure.parentElement?.parentElement as HTMLElement;
  expect(row.querySelector('.bg-destructive')).not.toBeNull();
  // One red bar on the page: the failure. The first SSID is 100% by definition, that is not a load.
  expect(container.querySelectorAll('.h-1\\.5 > .bg-destructive')).toHaveLength(1);
}, 15_000);

it('tells a screen reader in its own words how to move a widget', async () => {
  show('incidents');
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText(/^To move a widget, press/)).toBeInTheDocument();
  expect(screen.queryByText(/pick up a draggable item/)).not.toBeInTheDocument();
}, 15_000);

it('syncs the enabled controllers of the selected site only', async () => {
  useSiteStore.setState({ selectedSiteId: demoIds.dc });
  show('quick-actions');
  const lists: unknown[] = [];
  const answer = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.url === '/controllers/') lists.push(config.params);
    return answer(config);
  };
  renderWithProviders(<DashboardPage />);
  await userEvent.setup().click(await screen.findByRole('button', { name: /^Sync all/ }));
  await waitFor(() => expect(reads.some((url) => /^\/controllers\/[^/]+\/sync$/.test(url))).toBe(true));
  expect(lists).toEqual([expect.objectContaining({ site_id: demoIds.dc, is_active: true })]);
}, 15_000);

it('shows the incidents being mitigated and the devices nobody has looked at', async () => {
  analytics = { ...enterpriseAnalytics, incidents: { open: 0, investigating: 0, mitigating: 3, resolved: 0, total: 3 } };
  summary = { total_devices: 9, devices_online: 4, devices_offline: 1, devices_warning: 0 };
  show('device-status', 'incidents');
  renderWithProviders(<DashboardPage />);
  const tile = (await screen.findByText('Mitigating')).parentElement as HTMLElement;
  expect(tile).toHaveTextContent('3');
  const unknown = (await screen.findAllByText('Unknown'))[0].parentElement as HTMLElement;
  expect(unknown).toHaveTextContent('4');
});
