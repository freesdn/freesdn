// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Retry" on a cancelled import opens a new one on the same page. The roles of the old import stayed in the page: at
 * another site no device was the brain, nothing said so, and "Scan devices" sent the gateways of the old site.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/identity';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import ImportWizardPage from '../ImportWizardPage';

const OLD = '99999999-1111-4111-8111-111111111111';
const NEW = '99999999-2222-4222-8222-222222222222';
const HQ_FW = 'aaaaaaaa-1111-4111-8111-111111111111';
const BRANCH_FW = 'aaaaaaaa-2222-4222-8222-222222222222';
const session = (id: string, gateway: string, name: string, more: Record<string, unknown>) => ({
  id, organization_id: demoIds.org, site_id: demoIds.hq, status: 'in_progress', current_step: 2,
  discovered_devices: { [gateway]: { name, vendor: 'openwrt', host: '10.0.0.1', detected_version: '24.10', is_online: true } },
  role_assignments: {}, scan_results: {}, conflicts: [], reconciliation_decisions: {}, distribution_ids: [],
  verification_report: {}, initiated_by: null, created_at: '2026-12-20T10:00:00Z', ...more,
});

const oldAdapter = api.defaults.adapter;
let sent: Array<{ path: string; body: Record<string, unknown> }> = [];

beforeEach(() => {
  sent = [];
  useSiteStore.setState({ selectedSiteId: demoIds.branch });
  const sessions = [
    session(OLD, HQ_FW, 'HQ-EDGE-FW-01', { status: 'cancelled', role_assignments: { assignments: [{ gateway_id: HQ_FW, role: 'brain' }] } }),
    session(NEW, BRANCH_FW, 'BRANCH-FW-01', { site_id: demoIds.branch }),
  ];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const path = String(config.url);
    if (!/firewall\/import\//.test(path)) return (await demoAxiosAdapter(config)) as AxiosResponse;
    if (config.method === 'post') sent.push({ path, body: JSON.parse(String(config.data ?? '{}')) });
    return { config, status: 200, statusText: 'OK', headers: {}, data: path.includes(OLD) ? sessions[0] : sessions[1] } as AxiosResponse;
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useSiteStore.setState({ selectedSiteId: null });
});

it('starts a second import with the roles of its own devices', async () => {
  const user = userEvent.setup();
  renderWithProviders(<ImportWizardPage />, {
    initialPath: `/firewall/orchestration/import/${OLD}`,
    routePath: '/firewall/orchestration/import/:sessionId?',
  });
  await user.click(await screen.findByRole('link', { name: 'Retry' }));
  await user.click(await screen.findByRole('button', { name: 'Start import' }));
  expect(await screen.findByText('BRANCH-FW-01')).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole('combobox', { name: 'Role' })).toHaveTextContent('Brain'));
  await user.click(screen.getByRole('button', { name: 'Scan devices' }));
  await waitFor(() => expect(sent[sent.length - 1]?.path).toContain(NEW));
  expect(sent[sent.length - 1]?.body).toEqual({ payload: { roles: { [BRANCH_FW]: 'brain' } } });
});
