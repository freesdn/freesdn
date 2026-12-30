// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An account limited to some sites: the server refuses it whatever reaches further than one site (a site group, an SLA
 * policy for the organization, acknowledging a breach of one). The pages offer what is left, and say why.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import SiteGroupsPage from '@/pages/enterprise/site-groups/SiteGroupsPage';
import SLAPage from '@/pages/enterprise/sla/SLAPage';
import { enterpriseApi, sitesApi, slaApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  sitesApi: { getAll: vi.fn() },
  enterpriseApi: { listSiteGroups: vi.fn(), listDeviceGroups: vi.fn(), listSiteGroupSites: vi.fn() },
  slaApi: { getSummary: vi.fn(), listPolicies: vi.fn(), listBreaches: vi.fn(), acknowledgeBreach: vi.fn() },
}));

const list = (items: unknown[]) => ({ data: { items, total: items.length, page: 1, pages: 1 } }) as never;
const signIn = (site_access: Record<string, 'read' | 'write' | 'admin'> | null) =>
  useAuthStore.setState({ user: { ...makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['config:read', 'config:write'] }), site_access } });
const policy = (id: string, scope: string, scope_id: string | null) => ({
  id, organization_id: 'o', name: `Policy ${id}`, description: null, status: 'active', scope, scope_id, scope_name: null,
  thresholds: { health_score_min: 85 }, evaluation_window_minutes: 15, breach_after_consecutive: 3, warning_threshold_percent: 90,
  notification_channels: null, escalation_policy: null, current_compliance_percent: 90, last_evaluated_at: null,
  created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
});
const breach = (id: string, policy_id: string) => ({
  id, policy_id, organization_id: 'o', severity: 'warning', status: 'active', violated_metric: 'health_score_min', threshold_value: 85,
  actual_value: 40, deviation_percent: 52.9, started_at: '2026-12-20T00:00:00Z', resolved_at: null, acknowledged_at: null,
  acknowledged_by: null, duration_minutes: null, context: {}, notes: null,
});

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(sitesApi.getAll).mockResolvedValue(list([{ id: 'own', name: 'Annex' }, { id: 'seen', name: 'Depot' }]));
  vi.mocked(enterpriseApi.listSiteGroups).mockResolvedValue({
    data: [{ id: 'g', organization_id: 'o', name: 'Campus', description: null, parent_id: null, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z' }],
  } as never);
  vi.mocked(enterpriseApi.listDeviceGroups).mockResolvedValue({ data: [] } as never);
  vi.mocked(enterpriseApi.listSiteGroupSites).mockResolvedValue({ data: [{ id: 'seen', name: 'Depot' }] } as never);
  vi.mocked(slaApi.getSummary).mockResolvedValue({
    data: { total_policies: 2, active_policies: 2, active_breaches: 2, breaches_last_24h: 0, avg_compliance_percent: 90, worst_policy: null },
  } as never);
  vi.mocked(slaApi.listPolicies).mockResolvedValue({ data: { policies: [policy('org', 'organization', null), policy('site', 'site', 'own')], total: 2 } } as never);
  vi.mocked(slaApi.listBreaches).mockResolvedValue({ data: { breaches: [breach('b1', 'org'), breach('b2', 'site')], total: 2 } } as never);
});

describe('site groups', () => {
  const open = () => renderWithProviders(<SiteGroupsPage />, { initialPath: '/groups', routePath: '/groups/:tab?' });

  it('cannot be made, changed or deleted by an account limited to sites, and the page says why', async () => {
    signIn({ own: 'write' });
    open();
    expect(await screen.findByRole('button', { name: 'Edit Campus' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Delete Campus' })).toBeDisabled();
    expect(screen.getByRole('button', { name: /new site group/i })).toBeDisabled();
    expect(screen.getByText(/limited to some sites cannot create, change or delete/)).toBeInTheDocument();
  });

  it('are open to one without a limit', async () => {
    signIn(null);
    open();
    expect(await screen.findByRole('button', { name: 'Edit Campus' })).toBeEnabled();
    expect(screen.queryByText(/limited to some sites/)).not.toBeInTheDocument();
  });

  it('take in and let go only the sites the account may change', async () => {
    signIn({ own: 'write', seen: 'read' });
    const user = userEvent.setup();
    open();
    await user.click(await screen.findByRole('button', { name: 'Sites in Campus' }));
    const dialog = await screen.findByRole('dialog', { name: 'Sites in Campus' });
    expect(await within(dialog).findByRole('button', { name: 'Remove Depot from the group' })).toBeDisabled();
    await user.click(within(dialog).getByRole('combobox', { name: 'Site' }));
    expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['Annex']);
    await user.click(screen.getByRole('option', { name: 'Annex' }));
    expect(within(dialog).getByRole('button', { name: 'Add site' })).toBeEnabled();
  });
});

describe('SLA policies', () => {
  const open = (path: string) => renderWithProviders(<SLAPage />, { initialPath: path, routePath: '/sla/:tab?' });

  it('for the organization are not offered to an account limited to sites', async () => {
    signIn({ own: 'write', seen: 'read' });
    const user = userEvent.setup();
    open('/sla');
    await user.click(await screen.findByRole('button', { name: /new policy/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('combobox', { name: 'Scope' }));
    const scopes = (await screen.findAllByRole('option')).map((o) => o.textContent);
    expect(scopes).not.toContain('Organization');
    expect(scopes[0]).toBe('Site');
    await user.keyboard('{Escape}');
    await user.click(await within(dialog).findByRole('combobox', { name: 'Site' }));
    await waitFor(() => expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['Annex']));
  });

  it('decide who may acknowledge their breaches', async () => {
    signIn({ own: 'write' });
    open('/sla/breaches');
    const row = async (name: string) => (await screen.findByText(name)).closest('tr') as HTMLElement;
    expect(within(await row('Policy org')).getByRole('button', { name: /^Acknowledge/ })).toBeDisabled();
    expect(within(await row('Policy site')).getByRole('button', { name: /^Acknowledge/ })).toBeEnabled();
  });
});
