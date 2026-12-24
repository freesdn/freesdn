// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The alerts page, the alert rules page, the dashboard and the sidebar badge each keep their own copy of the fired
 * alerts. Acknowledging one refreshed the copy of that page only; the others went on showing it for up to a minute.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import AlertRulesPage from '@/pages/enterprise/alert-rules/AlertRulesPage';
import AlertsPage from '../AlertsPage';

vi.setConfig({ testTimeout: 30_000 });
const oldAdapter = api.defaults.adapter;
const sent: string[] = [];

beforeEach(() => {
  sent.length = 0;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method === 'post' && /\/alerts\/[^/]+\/acknowledge$/.test(String(config.url))) {
      sent.push(String(config.url));
      return { config, data: {}, status: 200, statusText: '', headers: {} } as AxiosResponse;
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it.each([
  ['the alerts page', AlertsPage, '/alerts/rules', '/alerts/:tab?', 'alert-instances'],
  ['the alert rules page', AlertRulesPage, '/alert-rules/alerts', '/alert-rules/:tab?', 'alert-instances-all'],
])('an alert acknowledged on %s is read again everywhere', async (_name, Page, initialPath, routePath, otherPage) => {
  const user = userEvent.setup();
  const { queryClient } = renderWithProviders(<Page />, { initialPath, routePath });
  for (const key of [otherPage, 'sidebar-alert-instances', 'dashboard-rule-alerts']) {
    queryClient.setQueryDefaults([key], { gcTime: Infinity });
    queryClient.setQueryData([key], { alerts: [] });
  }
  // The button is in the list on one page and in the details on the other.
  if (Page === AlertsPage) await user.click((await screen.findAllByRole('button', { name: /^View / }))[0]);
  await user.click((await screen.findAllByRole('button', { name: /^Acknowledge/ }))[0]);
  await waitFor(() => expect(sent).toHaveLength(1));
  for (const key of [otherPage, 'sidebar-alert-instances', 'dashboard-rule-alerts']) {
    await waitFor(() => expect(queryClient.getQueryState([key])?.isInvalidated).toBe(true));
  }
});

it('an acknowledged alert, neither active nor resolved, can be filtered for', async () => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const answer = await demoAxiosAdapter(config);
    const alerts = (answer.data as { alerts?: Array<{ status: string; title?: string }> } | null)?.alerts;
    if (alerts?.length && String(config.url).startsWith('/alert')) {
      return { ...answer, data: { ...answer.data, alerts: alerts.map((a, i) => ({ ...a, status: i === 0 ? 'acknowledged' : 'firing' })) } };
    }
    return answer;
  };
  const user = userEvent.setup();
  renderWithProviders(<AlertsPage />, { initialPath: '/alerts/rules', routePath: '/alerts/:tab?' });
  await screen.findAllByRole('button', { name: /^View / });
  await user.click(screen.getByRole('combobox', { name: 'Status' }));
  await user.click(await screen.findByRole('option', { name: 'Acknowledged' }));
  await waitFor(() => expect(screen.getAllByRole('button', { name: /^View / })).toHaveLength(1));
});
