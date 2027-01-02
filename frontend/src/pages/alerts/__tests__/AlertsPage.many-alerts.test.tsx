// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * With 5,001 firing alerts the page said "209 active, 69 critical" beside "5,001 firing": it counted the rows it had
 * read, at most 200 of each list.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import AlertsPage from '../AlertsPage';

vi.setConfig({ testTimeout: 30_000 });
const oldAdapter = api.defaults.adapter;
afterEach(() => { api.defaults.adapter = oldAdapter; });

const alert = (i: number) => ({
  id: `a${i}`, rule_id: 'r1', rule_name: 'Offline', status: 'firing', severity: i % 4 ? 'warning' : 'critical', title: `Alert ${i}`, message: 'm',
  triggered_at: '2026-12-30T10:00:00Z', created_at: '2026-12-30T10:00:00Z', details: {}, tags: [],
});

/** 200 rows of `firing` alerts, no incidents, and `events` failed sign-ins of which 2 are read. */
async function open(firing: number, events: number) {
  useAuthStore.setState({ user: makeUser({ is_org_admin: true }), isAuthenticated: true });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const answer = await demoAxiosAdapter(config);
    const url = String(config.url);
    const rows = Array.from({ length: Math.min(200, firing) }, (_, i) => alert(i));
    const data = /\/alert-rules\/alerts\/?$/.test(url) ? { alerts: rows, total: firing }
      : /\/alert-rules\/stats/.test(url) ? { ...answer.data, firing_alerts: firing, critical_firing: Math.ceil(firing / 4) }
        : /\/incidents\/?$/.test(url) ? { incidents: [], total: 0 }
          : /\/audit\/security/.test(url) ? { ...answer.data, items: answer.data.items.slice(0, 2).map((e: object) => ({ ...e, success: false, severity: 'low', risk_score: 1 })), total: events }
            : answer.data;
    return { ...answer, data };
  };
  renderWithProviders(<AlertsPage />, { initialPath: '/alerts', routePath: '/alerts/:tab?' });
  await waitFor(() => expect(tile('Firing alerts')).toHaveTextContent(firing.toLocaleString('en-US')));
}
const tile = (title: string) => screen.getAllByText(title).map((e) => e.closest('[data-slot="card"]')).find(Boolean) as HTMLElement;

it('counts the firing alerts that are not in the list too', async () => {
  await open(5001, 2);
  expect(tile('Active alerts')).toHaveTextContent('5,003');
  expect(tile('Critical')).toHaveTextContent(/1,251(?!\+)/);
  expect(tile('Failed security')).toHaveTextContent(/2(?!\+)/);
});

it('says "at least" where a list is cut and the server gives no count', async () => {
  await open(5001, 900);
  expect(tile('Active alerts')).toHaveTextContent('5,003+');
  expect(tile('Failed security')).toHaveTextContent('2+');
});

it('counts the rows as before when they are all there', async () => {
  await open(8, 2);
  expect(tile('Active alerts')).toHaveTextContent(/10(?!\+)/);
  expect(tile('Critical')).toHaveTextContent(/2(?!\+)/);
});
