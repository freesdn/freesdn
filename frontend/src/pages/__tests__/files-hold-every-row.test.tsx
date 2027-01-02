// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The CSV file of a page holds every row, also those past the first answer of the server, and only the rows the search
 * leaves. Clients held 1,000 of 10,000, recorders 200 of 700, integrations and webhooks 100, organizations 200, and the
 * files of Sites and PBX ignored the search: all without a word.
 */
import type { ComponentType } from 'react';
import type { InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { savedFiles } from '@/test-utils/savedFiles';
import AccessPointsPage from '../access-points/AccessPointsPage';
import AgentsPage from '../agents/AgentsPage';
import NVRListPage from '../cameras/NVRListPage';
import ControllersPage from '../controllers/ControllersPage';
import { SLAReportsPanel } from '../enterprise/sla/SLAReportsPanel';
import IntegrationsPage from '../integrations/IntegrationsPage';
import NetworkClientsPage from '../network/NetworkClientsPage';
import VlansPage from '../network/VlansPage';
import WifiNetworksPage from '../network/WifiNetworksPage';
import OrganizationsPage from '../organizations/OrganizationsPage';
import SitesPage from '../sites/SitesPage';
import SwitchesPage from '../switches/SwitchesPage';
import PBXPage from '../voip/PBXPage';
import WebhooksPage from '../webhooks/WebhooksPage';

vi.setConfig({ testTimeout: 60_000 });
vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));

type Row = Record<string, unknown>;
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState();
let rows: Row[];
let refuseFrom: number;
let asked: boolean;

/** The server: one list of many rows, cut as it is asked for and at the most it gives. The rest is the demo. */
function serve(list: string, count: number, most: number) {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = new URL(api.getUri(config), 'http://x.test');
    const answer = await demoAxiosAdapter({ ...config, params: undefined });
    if (url.pathname.replace(/^\/api\/v1/, '').replace(/\/$/, '') !== list || config.method !== 'get') return answer;
    asked = true;
    const data = answer.data as Row[] | { items: Row[] };
    const base = Array.isArray(data) ? data : data.items;
    expect(base.length, `the demo has rows for ${list}`).toBeGreaterThan(0);
    rows = Array.from({ length: count }, (_, i) => ({ ...base[i % base.length], id: `id-${i}`, name: `row ${i}.`, display_name: `row ${i}.`, hostname: `row ${i}.` }));
    const number = (...names: string[]) => names.map((n) => url.searchParams.get(n)).filter(Boolean).map(Number)[0];
    const size = Math.min(number('limit', 'per_page', 'page_size') ?? 20, most);
    const from = number('offset', 'skip') ?? ((number('page') ?? 1) - 1) * size;
    if (from >= refuseFrom) throw Object.assign(new Error('away'), { isAxiosError: true, config, response: { status: 503, data: { detail: 'Database away' }, headers: {}, config } });
    const cut = rows.slice(from, from + size);
    return { ...answer, data: Array.isArray(data) ? cut : { ...data, items: cut, total: count, page: from / size + 1, per_page: size, pages: Math.ceil(count / size) } };
  };
}

beforeEach(() => {
  refuseFrom = Infinity;
  asked = false;
  useAuthStore.setState({ user: { id: 'u', username: 'u', organization_id: 'o', role: 'super_admin', is_superuser: true, is_active: true, permissions: ['*'], roles: ['super_admin'] } as unknown as User, isAuthenticated: true });
  useSiteStore.setState({ selectedSiteId: null });
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldUser);
  vi.restoreAllMocks();
});

const exportButton = () => screen.findByRole('button', { name: /^export/i });
/** Opens the page and presses Export once the list is there. */
async function open(Page: ComponentType, path: string) {
  renderWithProviders(<Page />, { initialPath: path });
  await screen.findAllByText('row 0.');
  await waitFor(async () => expect(await exportButton()).toBeEnabled());
}
const names = (text: string) => text.match(/row \d+\./g) ?? [];

const PAGES: [string, ComponentType, string, number, number][] = [
  ['Clients', NetworkClientsPage, '/network/clients', 1050, 1000],
  ['Recorders', NVRListPage, '/cameras/nvrs', 450, 200],
  ['Integrations', IntegrationsPage, '/integrations', 250, 100],
  ['Webhooks', WebhooksPage, '/webhooks', 250, 100],
  ['Organizations', OrganizationsPage, '/organizations', 450, 200],
  ['Sites', SitesPage, '/sites', 250, 100],
  ['PBX', PBXPage, '/voip/pbx', 250, 100],
];

describe.each(PAGES)('%s', (_name, Page, list, count, most) => {
  it('the file holds every row', async () => {
    serve(list, count, most);
    const saved = savedFiles();
    await open(Page, list);
    await userEvent.click(await exportButton());
    const file = await saved.one();
    expect(new Set(names(file.text)).size).toBe(count);
    expect(file.name).not.toMatch(/first/);
  });

  it('the file follows the search, also past the first answer', async () => {
    serve(list, count, most);
    const saved = savedFiles();
    await open(Page, list);
    const search = screen.queryAllByRole('searchbox')[0] ?? screen.getAllByRole('textbox')[0];
    fireEvent.change(search, { target: { value: `row ${count - 1}.` } });
    if (list !== '/network/clients') await waitFor(() => expect(screen.queryByText('row 0.')).toBeNull());
    await userEvent.click(await exportButton());
    expect([...new Set(names((await saved.one()).text))]).toEqual([`row ${count - 1}.`]);
  });
});

it.each<[string, ComponentType, string]>([
  ['Access points', AccessPointsPage, '/access-points'],
  ['Agents', AgentsPage, '/agents'],
  ['Controllers', ControllersPage, '/controllers'],
  ['VLANs', VlansPage, '/network/vlans'],
  ['WiFi', WifiNetworksPage, '/network/wifi'],
  ['Switches', SwitchesPage, '/switches'],
  ...PAGES.map(([name, Page, list]): [string, ComponentType, string] => [name, Page, list]),
])('%s: a list without rows has no file with only a header', async (_name, Page, list) => {
  serve(list, 0, 100);
  renderWithProviders(<Page />, { initialPath: list });
  await waitFor(() => expect(asked).toBe(true));
  await waitFor(async () => expect(await exportButton()).toBeDisabled());
  await new Promise((r) => setTimeout(r, 50));
  expect(await exportButton()).toBeDisabled();
});

it.each([['csv', '\uFEFFpolicy\nTüre 交换机'], ['pdf', 'policy\nTüre 交换机']])('SLA report: a %s is saved so that a program for it can read it', async (format, text) => {
  api.defaults.adapter = async (config) => {
    const answer = await demoAxiosAdapter(config);
    if (config.url === '/sla/reports') return { ...answer, data: { total: 1, reports: [{ id: 'r1', title: 'December', format, status: 'ready', period_start: '2026-12-01T00:00:00Z', period_end: '2026-12-31T00:00:00Z', generated_at: '2026-12-31T08:00:00Z' }] } };
    if (config.url === '/sla/reports/r1/download') return { ...answer, data: new Blob(['policy\nTüre 交换机'], { type: format === 'csv' ? 'text/csv' : 'application/pdf' }) };
    return answer;
  };
  const saved = savedFiles();
  renderWithProviders(<SLAReportsPanel policies={[]} />, { initialPath: '/sla/reports' });
  await userEvent.click(await screen.findByRole('button', { name: /download.*December/i }));
  expect(await saved.one()).toMatchObject({ name: `sla-report-r1.${format}`, text });
});

describe('Clients, of which the page holds the first 1,000', () => {
  it('a page that is refused in the middle: no half file, and a word', async () => {
    serve('/network/clients', 2500, 1000);
    const saved = savedFiles();
    await open(NetworkClientsPage, '/network/clients');
    refuseFrom = 2000;
    await userEvent.click(await exportButton());
    expect(await screen.findByText('Export failed')).toBeInTheDocument();
    expect(saved.files).toEqual([]);
    expect(await exportButton()).toBeEnabled();
  });

  it('a search that matches nothing: no empty file, and a word', async () => {
    serve('/network/clients', 1050, 1000);
    const saved = savedFiles();
    await open(NetworkClientsPage, '/network/clients');
    fireEvent.change(screen.queryAllByRole('searchbox')[0] ?? screen.getAllByRole('textbox')[0], { target: { value: 'nobody' } });
    await userEvent.click(await exportButton());
    expect(await screen.findByText('No row matches the filters, so no file was saved.')).toBeInTheDocument();
    expect(saved.files).toEqual([]);
  });
});
