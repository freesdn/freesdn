// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Controller discovery on the Discovery page. The numbers read names that the server does not send (0 found, always),
 * the entry of a PBX and a disabled controller could be asked and never answer, "All controllers" was over with the
 * first of them, and ran on every site while the list showed one. The end of a scan hid the server's notes about it.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { useSiteStore } from '@/stores/siteStore';
import DiscoveryPage from '../DiscoveryPage';

let socket: ((msg: unknown) => void) | undefined;
vi.mock('@/hooks/useWebSocket', () => ({
  useWebSocket: (options: { onMessage?: (msg: unknown) => void }) => { socket = options.onMessage; return {}; },
}));

const oldAdapter = api.defaults.adapter;
let answer: (path: string, method: string) => unknown;
let started: string[];

const controller = (id: string, name: string, site_id: string, over: Record<string, unknown> = {}) => ({
  id, name, site_id, controller_type: 'omada', host: `${id}.example.test`, status: 'connected', is_active: true,
  last_sync: null, config: {}, ...over,
});
const CONTROLLERS = [
  controller('c-a', 'Core Omada', 's-1'),
  controller('c-b', 'Branch Omada', 's-1'),
  controller('c-off', 'Old Omada', 's-1', { is_active: false }),
  controller('c-pbx', 'Office PBX', 's-1', { controller_type: 'freepbx', status: 'unknown', config: { paired_from: 'voip.pbx' } }),
  controller('c-far', 'Far Omada', 's-2'),
  controller('c-gs', 'Desk phone', 's-2', { controller_type: 'grandstream', status: 'disconnected' }),
];
const SITES = [{ id: 's-1', name: 'North' }, { id: 's-2', name: 'South' }];

/** What tasks/discovery.py publishes, as the server's socket wraps it. */
const event = (type: string, id: string, name: string, more: Record<string, unknown> = {}) => act(() => {
  socket?.({ type: 'event', event: { event_type: `discovery.${type}`, payload: { controller_id: id, controller_name: name, ...more } } });
});
const stats = (found: number, created: number, updated: number) => ({
  stats: { devices_discovered: found, devices_created: created, devices_updated: updated, devices_over_quota: 0 },
});

beforeEach(() => {
  started = [];
  answer = () => undefined;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const path = String(config.url);
    const method = String(config.method).toLowerCase();
    const site = (config.params as { site_id?: string } | undefined)?.site_id;
    let own = await answer(path, method);
    if (own === undefined && method === 'post' && /^\/discovery\/(all|sites|controllers)/.test(path)) {
      started.push(path.split('?')[0]);
      own = { status: 'started', message: '' };
    }
    if (own === undefined && method === 'get' && path === '/controllers/') {
      const items = CONTROLLERS.filter((c) => !site || c.site_id === site);
      own = { items, total: items.length };
    }
    if (own === undefined && method === 'get' && path === '/sites/') own = { items: SITES, total: SITES.length };
    if (own !== undefined) return { data: own, status: 200, statusText: 'OK', headers: {}, config } as AxiosResponse;
    return (await demoAxiosAdapter(config)) as AxiosResponse;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useSiteStore.setState({ selectedSiteId: null });
  vi.useRealTimers();
});

const render = () => renderWithProviders(<DiscoveryPage />, { initialPath: '/discovery/controllers', routePath: '/discovery/:tab?' });
const card = (label: string) => screen.getByText(label).parentElement as HTMLElement;
const row = async (name: string) => (await screen.findByRole('cell', { name })).closest('tr') as HTMLElement;

it('shows the numbers of the discovery', async () => {
  const user = userEvent.setup();
  render();
  await user.click(within(await row('Core Omada')).getByRole('button', { name: 'Start discovery: Core Omada' }));
  await waitFor(() => expect(started).toEqual(['/discovery/controllers/c-a']));
  event('started', 'c-a', 'Core Omada');
  event('completed', 'c-a', 'Core Omada', stats(12, 3, 9));
  expect(card('Total found')).toHaveTextContent('Total found12');
  expect(card('New devices')).toHaveTextContent('New devices3');
  expect(card('Updated')).toHaveTextContent('Updated9');
  expect(card('Failed')).toHaveTextContent('Failed0');
}, 15_000);

it('finds a controller by the type its row shows', async () => {
  const user = userEvent.setup();
  render();
  await row('Core Omada');
  await user.type(screen.getByPlaceholderText('Search controllers…'), 'tp-link omada ');
  expect(await screen.findByRole('cell', { name: 'Core Omada' })).toBeInTheDocument();
}, 15_000);

it('starts nothing on the entry of a PBX or a phone, or on a disabled controller, which never answer', async () => {
  const user = userEvent.setup();
  render();
  await row('Core Omada');
  expect(within(await row('Old Omada')).getByRole('button', { name: 'Start discovery: Old Omada' })).toBeDisabled();
  expect(within(await row('Desk phone')).getByRole('button', { name: 'Start discovery: Desk phone' })).toBeDisabled();
  expect(screen.queryByRole('cell', { name: 'Office PBX' })).not.toBeInTheDocument();
  await user.click(screen.getByRole('combobox', { name: 'Controller' }));
  await screen.findByRole('option', { name: 'Core Omada' });
  expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['All controllers', 'Core Omada', 'Branch Omada', 'Far Omada']);
}, 15_000);

it('adds up a discovery of all controllers of the site and waits for the last of them', async () => {
  useSiteStore.setState({ selectedSiteId: 's-1' });
  const user = userEvent.setup();
  render();
  await row('Core Omada');
  expect(screen.queryByRole('cell', { name: 'Far Omada' })).not.toBeInTheDocument();
  await user.click(screen.getAllByRole('button', { name: 'Start discovery' })[0]);
  // The list shows one site, so the others are left alone.
  await waitFor(() => expect(started).toEqual(['/discovery/sites/s-1']));
  event('started', 'c-a', 'Core Omada');
  event('completed', 'c-a', 'Core Omada', stats(12, 3, 9));
  expect(screen.getByRole('button', { name: 'Discovering…' })).toBeDisabled();
  // A scheduled one of another site is not a part of it.
  event('completed', 'c-far', 'Far Omada', stats(100, 100, 0));
  event('started', 'c-b', 'Branch Omada');
  event('failed', 'c-b', 'Branch Omada', { error: 'DiscoveryFailed' });
  expect(card('Total found')).toHaveTextContent('Total found12');
  expect(card('Failed')).toHaveTextContent('Failed1');
  // The server's code for it is no text for people.
  expect(screen.getByText('Discovery failed on Branch Omada')).toBeInTheDocument();
  expect(screen.queryByText('DiscoveryFailed')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Discovering…' })).not.toBeInTheDocument();
}, 15_000);

it('stops waiting for a controller that does not start', async () => {
  const user = userEvent.setup();
  render();
  const start = within(await row('Core Omada')).getByRole('button', { name: 'Start discovery: Core Omada' });
  vi.useFakeTimers({ shouldAdvanceTime: true });
  await user.click(start);
  await waitFor(() => expect(start).toBeDisabled());
  act(() => { vi.advanceTimersByTime(61_000); });
  await waitFor(() => expect(start).toBeEnabled());
  expect(screen.getByText(/^No news of Core Omada for a minute/)).toBeInTheDocument();
}, 15_000);

it('does not say that there are no controllers when their list could not be read', async () => {
  answer = (path, method) => (method === 'get' && path === '/controllers/' ? Promise.reject(new Error('boom')) : undefined);
  render();
  expect(await screen.findByRole('button', { name: 'Try again' }, { timeout: 8000 })).toBeInTheDocument();
  expect(screen.queryByText(/^No controllers found/)).not.toBeInTheDocument();
  expect(screen.queryByText('Controllers (0)')).not.toBeInTheDocument();
}, 15_000);

it('takes the keyboard into the wizard and back to its button', async () => {
  useSiteStore.setState({ selectedSiteId: 's-1' });
  const user = userEvent.setup();
  renderWithProviders(<DiscoveryPage />, { initialPath: '/discovery', routePath: '/discovery/:tab?' });
  await user.click(await screen.findByRole('button', { name: 'Wizard' }));
  expect(screen.getByRole('heading', { name: 'Scan wizard' })).toHaveFocus();
  await user.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Wizard' })).toHaveFocus());
}, 15_000);

it('offers the controllers of the site that is chosen in the wizard, also when the header has another', async () => {
  useSiteStore.setState({ selectedSiteId: 's-1' });
  const user = userEvent.setup();
  renderWithProviders(<DiscoveryPage />, { initialPath: '/discovery', routePath: '/discovery/:tab?' });
  await user.click(await screen.findByRole('button', { name: 'Wizard' }));
  await user.click(screen.getByRole('button', { name: /^Controller/ }));
  await user.click(screen.getByRole('button', { name: 'Next' }));
  await user.click(screen.getByRole('combobox', { name: 'Site' }));
  await user.click(await screen.findByRole('option', { name: 'South' }));
  await user.click(await screen.findByRole('combobox', { name: 'Controller' }));
  expect(await screen.findByRole('option', { name: /Far Omada/ })).toBeInTheDocument();
}, 15_000);

it('shows what the server notes about a finished scan, and no code for its phase', async () => {
  const note = 'Only the first 1 of 900 discovered hosts are available from this worker; re-run the scan against a narrower range.';
  let phase = 'running';
  answer = (path, method) => {
    if (method === 'post' && path.endsWith('/discovery/scan')) return { scan_id: 's9', status: 'running', message: '' };
    if (path.endsWith('/s9/progress')) return { scan_id: 's9', status: phase, current_phase: 'port_scanning', progress_pct: 40, total_hosts: 254, scanned_hosts: 100, discovered_hosts: 3 };
    if (path.endsWith('/s9/results')) return { scan_id: 's9', status: 'completed', total_discovered: 900, devices: [{ ip_address: '192.0.2.10', open_ports: [], is_manageable: false }], errors: [note] };
    return undefined;
  };
  const user = userEvent.setup();
  renderWithProviders(<DiscoveryPage />, { initialPath: '/discovery', routePath: '/discovery/:tab?' });
  await user.type(await screen.findByPlaceholderText(/^e\.g\. 192/), '192.0.2.0/24');
  await user.click(screen.getByRole('button', { name: 'Scan' }));
  await screen.findByText('Discovery scan', undefined, { timeout: 8000 });
  expect(screen.queryByText('port_scanning')).not.toBeInTheDocument();
  phase = 'completed';
  expect(await screen.findByText(note, undefined, { timeout: 8000 })).toBeInTheDocument();
}, 30_000);

it('gives up a scan that the server no longer has', async () => {
  let gone = false;
  answer = (path, method) => {
    if (method === 'post' && path.endsWith('/discovery/scan')) return { scan_id: 's9', status: 'running', message: '' };
    if (path.endsWith('/s9/progress')) {
      if (gone) return Promise.reject(Object.assign(new Error('404'), { isAxiosError: true, response: { status: 404, data: { detail: 'Scan not found' } } }));
      return { scan_id: 's9', status: 'running', progress_pct: 40 };
    }
    return undefined;
  };
  const user = userEvent.setup();
  renderWithProviders(<DiscoveryPage />, { initialPath: '/discovery', routePath: '/discovery/:tab?' });
  await user.type(await screen.findByPlaceholderText(/^e\.g\. 192/), '192.0.2.0/24');
  await user.click(screen.getByRole('button', { name: 'Scan' }));
  await screen.findByText('Discovery scan', undefined, { timeout: 8000 });
  gone = true;
  expect(await screen.findByRole('button', { name: 'Scan' }, { timeout: 15_000 })).toBeEnabled();
  expect(screen.queryByText('Discovery scan')).not.toBeInTheDocument();
}, 30_000);
