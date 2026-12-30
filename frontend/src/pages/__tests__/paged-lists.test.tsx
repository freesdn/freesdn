// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A page past the end. On page 2, another site or a shorter time range left fewer rows, or a page remembered for Back
 * belonged to a list that is shorter now: the list read "No log entries found" while its first page had rows, and with
 * one page left there was no button to get back. The system logs, the firmware devices, the device health table, the
 * marketplace, the AI call log and the SLA reports all did.
 */
import type { ReactElement } from 'react';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { DeviceHealthTable } from '@/pages/enterprise/health/components/DeviceHealthTable';
import { SLAReportsPanel } from '@/pages/enterprise/sla/SLAReportsPanel';
import FirmwarePage from '@/pages/firmware/FirmwarePage';
import LogsPage from '@/pages/logs/LogsPage';
import MarketplacePage from '@/pages/marketplace/MarketplacePage';
import SecurityPage from '@/pages/security/SecurityPage';
import AISettingsPage from '@/pages/settings/AISettingsPage';

interface List {
  name: string;
  ui: () => ReactElement;
  path: string;
  route: string;
  /** The read of the list, its key for the rows, and the size of a page. */
  read: RegExp;
  rows: string;
  size: number;
  next: RegExp;
}

function HealthOfSite() {
  return <DeviceHealthTable siteId={useSiteStore((s) => s.selectedSiteId) ?? undefined} />;
}

const LOGS: List = { name: 'system logs', ui: () => <LogsPage />, path: '/logs/all-logs', route: '/logs/:tab', read: /^\/logs\/?$/, rows: 'items', size: 50, next: /^Next$/ };
const FIRMWARE: List = { name: 'firmware devices', ui: () => <FirmwarePage />, path: '/firmware', route: '/firmware/:tab?', read: /\/firmware\/devices/, rows: 'items', size: 0, next: /^Next$/ };
const HEALTH: List = { name: 'device health', ui: () => <HealthOfSite />, path: '/health', route: '/health', read: /\/health\/devices$/, rows: 'devices', size: 0, next: /^Next$/ };
const AUDIT: List = { name: 'audit log', ui: () => <SecurityPage />, path: '/security/audit', route: '/security/:tab', read: /^\/audit\/logs$/, rows: 'items', size: 50, next: /^Next page$/ };
const MARKET: List = { name: 'marketplace', ui: () => <MarketplacePage />, path: '/marketplace', route: '/marketplace', read: /^\/marketplace\/plugins$/, rows: 'plugins', size: 20, next: /^Next$/ };
const AI: List = { name: 'AI call log', ui: () => <AISettingsPage />, path: '/settings/ai', route: '/settings/ai', read: /\/ai\/governance\/logs$/, rows: 'logs', size: 20, next: /^Next$/ };

const oldAdapter = api.defaults.adapter;
let list: List;
let pages: number;
let read: Array<{ page: number; site: string | null }>;

beforeEach(() => {
  window.sessionStorage.clear();
  window.localStorage.clear();
  useSiteStore.setState({ selectedSiteId: 'site-1' });
  pages = 3;
  read = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = new URL(api.getUri(config), 'http://x.test');
    const path = url.pathname.replace(/^\/api(\/v1)?/, '');
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (config.method !== 'get' || !list.read.test(path)) return res;
    const q = url.searchParams;
    const size = list.size || Number(q.get('page_size') ?? q.get('limit'));
    const page = q.has('offset') ? Number(q.get('offset')) / size + 1 : Number(q.get('page') ?? 1);
    read.push({ page, site: q.get('site_id') });
    // The rows of the demo's first page stand for those of any page.
    const first = (await demoAxiosAdapter({ ...config, url: `${path}?page=1`, params: undefined })) as AxiosResponse;
    const rows = page <= pages ? first.data[list.rows] : [];
    return { ...res, data: { ...first.data, [list.rows]: rows, total: pages * size, pages, page } };
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  act(() => useSiteStore.setState({ selectedSiteId: null }));
});

const open = () => renderWithProviders(list.ui(), { initialPath: list.path, routePath: list.route });
const last = () => read[read.length - 1];

async function toPageTwo() {
  await waitFor(() => expect(last()?.page).toBe(1), { timeout: 5000 });
  await userEvent.setup().click(await screen.findByRole('button', { name: list.next }, { timeout: 5000 }));
  await waitFor(() => expect(last().page).toBe(2));
}

describe('a remembered page that is past the end', { timeout: 30_000 }, () => {
  it.each([LOGS, FIRMWARE, HEALTH, AUDIT, MARKET, AI])('steps back to the last page: $name', async (l) => {
    list = l;
    const first = open();
    await toPageTwo();
    first.unmount();
    pages = 1;
    read = [];
    open();
    await waitFor(() => expect(read[0]?.page).toBe(2), { timeout: 5000 });
    await waitFor(() => expect(last().page).toBe(1));
  });
});

describe('another site', { timeout: 30_000 }, () => {
  it.each([LOGS, FIRMWARE, HEALTH, AUDIT])('starts at its first page: $name', async (l) => {
    list = l;
    open();
    await toPageTwo();
    act(() => useSiteStore.setState({ selectedSiteId: 'site-2' }));
    await waitFor(() => expect(last()).toEqual({ page: 1, site: 'site-2' }));
  });
});

it('steps back when the last schedule of a page is gone', async () => {
  list = { name: 'SLA schedules', ui: () => <SLAReportsPanel policies={[]} />, path: '/sla', route: '/sla', read: /^\/sla\/report-schedules$/, rows: 'schedules', size: 25, next: /^Next$/ };
  const queryClient = makeTestQueryClient();
  renderWithProviders(list.ui(), { initialPath: '/sla', routePath: '/sla', queryClient });
  await waitFor(() => expect(last()?.page).toBe(1));
  // Two lists, each with its pager once it was read: the schedules' is the second.
  const next = () => screen.getAllByRole('button', { name: list.next })[1];
  await waitFor(() => expect(next()).toBeEnabled());
  await userEvent.setup().click(next());
  await waitFor(() => expect(last().page).toBe(2));
  pages = 1;
  await act(() => queryClient.invalidateQueries());
  await waitFor(() => expect(last().page).toBe(1));
}, 20_000);
