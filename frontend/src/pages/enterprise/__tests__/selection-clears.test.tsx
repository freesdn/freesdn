// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Clear selection", and a finished bulk action, took the bar away and left every checkbox ticked. The next tick
 * brought the old rows back: one more device, and the bar decommissioned or deleted the earlier ones with it.
 * Each box also names its row.
 */
import type { ReactElement } from 'react';
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import AlertRulesPage from '@/pages/enterprise/alert-rules/AlertRulesPage';
import BulkOperationsPage from '@/pages/enterprise/bulk-ops/BulkOperationsPage';
import IncidentsPage from '@/pages/enterprise/incidents/IncidentsPage';
import LifecyclePage from '@/pages/enterprise/lifecycle/LifecyclePage';
import ReconciliationPage from '@/pages/enterprise/reconciliation/ReconciliationPage';
import SiteGroupsPage from '@/pages/enterprise/site-groups/SiteGroupsPage';
import SLAPage from '@/pages/enterprise/sla/SLAPage';
import ConfigTemplatesPage from '@/pages/enterprise/templates/ConfigTemplatesPage';
import { alertRulesApi, correlationApi, devicesApi, enterpriseApi, notificationApi, sitesApi, slaApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  sitesApi: { getAll: vi.fn() },
  devicesApi: { getAll: vi.fn() },
  enterpriseApi: { listSiteGroups: vi.fn(), listDeviceGroups: vi.fn(), listTemplates: vi.fn(), listBulkOperations: vi.fn() },
  slaApi: { getSummary: vi.fn(), listPolicies: vi.fn(), listBreaches: vi.fn() },
  alertRulesApi: { getStats: vi.fn(), listRules: vi.fn(), listAlerts: vi.fn() },
  notificationApi: { getProviders: vi.fn(), getProviderTypes: vi.fn() },
  correlationApi: { getStats: vi.fn(), listIncidents: vi.fn(), listRules: vi.fn() },
}));

const at = '2026-12-20T00:00:00Z';
const row = (id: string, name: string) => ({
  id, name, organization_id: 'o', description: null, created_at: at, updated_at: at, status: 'active', severity: 'warning',
});
const pair = (more: Record<string, unknown>) => [{ ...row('r-1', 'First row'), ...more }, { ...row('r-2', 'Second row'), ...more }];
const job = (n: string) => ({
  job_id: `${n.repeat(8)}-0000-0000-0000-000000000001`, operation: 'reboot', status: 'running', devices_total: 1, devices_completed: 0,
  devices_failed: 0, devices_skipped: 0, current_stage: 0, created_at: at, started_at: at, completed_at: null, error_message: null, device_results: null,
});

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  const answer = (mock: unknown, data: unknown) => vi.mocked(mock as () => Promise<unknown>).mockResolvedValue({ data });
  answer(sitesApi.getAll, { items: [], total: 0 });
  answer(devicesApi.getAll, { items: pair({ site_id: 's', lifecycle_state: 'managed', device_type: 'switch', ip_address: null }), total: 2 });
  answer(enterpriseApi.listSiteGroups, pair({ parent_id: null }));
  answer(enterpriseApi.listDeviceGroups, pair({ site_id: 's', is_active: true, filter_rules: {} }));
  answer(enterpriseApi.listTemplates, pair({ scope: 'organization', scope_id: null, device_type: null, config: {}, priority: 100, is_active: true }));
  answer(enterpriseApi.listBulkOperations, [job('a'), job('b')]);
  answer(slaApi.getSummary, { total_policies: 2, active_policies: 2, active_breaches: 2, breaches_last_24h: 0, avg_compliance_percent: 90, worst_policy: null });
  answer(slaApi.listPolicies, { policies: pair({ scope: 'organization', scope_id: null, scope_name: null, thresholds: { health_score_min: 85 }, current_compliance_percent: 90, last_evaluated_at: null }), total: 2 });
  answer(slaApi.listBreaches, { breaches: pair({ policy_id: 'r-1', violated_metric: 'health_score_min', threshold_value: 85, actual_value: 40, deviation_percent: 52, started_at: at }), total: 2 });
  answer(alertRulesApi.getStats, { active_rules: 2, firing_alerts: 0, alerts_last_24h: 0, critical_firing: 0 });
  answer(alertRulesApi.listRules, { rules: pair({ rule_type: 'device_offline', scope: 'organization', conditions: {}, notification_channels: {}, tags: [], cooldown_seconds: 300, fire_count: 0 }), total: 2 });
  answer(alertRulesApi.listAlerts, { alerts: [], total: 0 });
  answer(notificationApi.getProviders, []);
  answer(notificationApi.getProviderTypes, []);
  answer(correlationApi.getStats, { active_rules: 0, open_incidents: 2, incidents_last_24h: 0, total_rules: 0 });
  answer(correlationApi.listIncidents, { incidents: pair({ title: 'Down', status: 'open', event_count: 1, affected_devices: [], opened_at: at }), total: 2 });
  answer(correlationApi.listRules, { rules: [], total: 0 });
});

const TABLES: [string, ReactElement, string, string, string][] = [
  ['site groups', <SiteGroupsPage />, '/groups', '/groups/:tab?', 'First row'],
  ['device groups', <SiteGroupsPage />, '/groups/device-groups', '/groups/:tab?', 'First row'],
  ['lifecycle', <LifecyclePage />, '/lifecycle', '/lifecycle', 'First row'],
  ['reconciliation', <ReconciliationPage />, '/reconciliation', '/reconciliation', 'First row'],
  ['templates', <ConfigTemplatesPage />, '/templates', '/templates', 'First row'],
  ['bulk operations', <BulkOperationsPage />, '/bulk-operations', '/bulk-operations', 'Reboot aaaaaaaa'],
  ['SLA policies', <SLAPage />, '/sla/policies', '/sla/:tab?', 'First row'],
  ['SLA breaches', <SLAPage />, '/sla/breaches', '/sla/:tab?', 'First row (Health score (minimum))'],
  ['alert rules', <AlertRulesPage />, '/alert-rules', '/alert-rules/:tab?', 'First row'],
  ['incidents', <IncidentsPage />, '/incidents', '/incidents/:tab?', 'Down'],
];

it.each(TABLES)('clears the ticks with the selection: %s', async (_name, page, initialPath, routePath, rowName) => {
  const user = userEvent.setup();
  renderWithProviders(page, { initialPath, routePath });
  await waitFor(() => expect(screen.getAllByRole('row')).toHaveLength(3));
  const tick = (n: number) => within(screen.getAllByRole('row')[n]).getByRole('checkbox');
  // Every box said "Select row".
  expect(tick(1)).toHaveAccessibleName(`Select ${rowName}`);
  await user.click(tick(1));
  await user.click(await screen.findByRole('button', { name: 'Clear selection' }));
  expect(tick(1)).not.toBeChecked();
  await user.click(tick(2));
  expect(await screen.findByText(/^1 .*selected/)).toBeInTheDocument();
});
