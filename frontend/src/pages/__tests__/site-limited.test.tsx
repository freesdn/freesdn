// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Accounts limited to some sites, on the pages whose records belong to the organization or to one site. The server
 * refuses such an account whatever reaches every site (alert_rules.py `_verify_scope_ids`, enterprise.py
 * `_verify_template_scope`, correlation.py), and a change to a record of a site where it may only look.
 */
import type { ReactElement } from 'react';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoIds } from '@/demo/identity';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import type { SiteAccess } from '@/lib/siteAccess';
import AlertsPage from '@/pages/alerts/AlertsPage';
import { GatewayDiagnosticsTab } from '@/pages/firewall/gateway-tabs/GatewayDiagnosticsTab';
import CredentialsPage from '@/pages/credentials/CredentialsPage';
import AlertRulesPage from '@/pages/enterprise/alert-rules/AlertRulesPage';
import IncidentsPage from '@/pages/enterprise/incidents/IncidentsPage';
import SLAPage from '@/pages/enterprise/sla/SLAPage';
import ConfigTemplatesPage from '@/pages/enterprise/templates/ConfigTemplatesPage';
import RolesPage from '@/pages/roles/RolesPage';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

const HQ_ONLY: SiteAccess = { [demoIds.hq]: 'write', [demoIds.branch]: 'read' };
const oldAdapter = api.defaults.adapter;
const before = useAuthStore.getState().user;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = demoAxiosAdapter;
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: before });
});

function open(page: ReactElement, path: string, site_access: SiteAccess = HQ_ONLY, permissions = ['*']) {
  useAuthStore.setState({ user: { ...makeUser({ role: 'site_admin', is_org_admin: false, permissions }), site_access } });
  renderWithProviders(page, { initialPath: path, routePath: `/${path.split('/')[1]}/:tab?` });
  return userEvent.setup();
}
const button = (name: string | RegExp) => screen.getByRole('button', { name });

it('changes the configuration templates of its own sites only', async () => {
  const user = open(<ConfigTemplatesPage />, '/templates');
  await screen.findByText('Org baseline');
  for (const name of ['Org baseline', 'Branch uplink policy']) {
    expect(button(`Edit ${name}`)).toBeDisabled();
    expect(button(`Delete ${name}`)).toBeDisabled();
  }
  for (const name of ['HQ wireless', 'Floor 3 phones']) expect(button(`Edit ${name}`)).toBeEnabled();

  await user.click(button('New template'));
  const dialog = await screen.findByRole('dialog');
  const scope = within(dialog).getByRole('combobox', { name: 'Scope' });
  expect(scope).toHaveTextContent('Site');
  await user.click(scope);
  expect(await screen.findByRole('option', { name: 'Organization' })).toHaveAttribute('aria-disabled', 'true');
  expect(screen.getByRole('option', { name: 'Site group' })).toHaveAttribute('aria-disabled', 'true');
  expect(screen.getByRole('option', { name: 'Site' })).not.toHaveAttribute('aria-disabled', 'true');
});

it('adds no alert rule, since the form makes one for the whole organization', async () => {
  open(<AlertRulesPage />, '/alert-rules');
  await screen.findByText('Device offline');
  expect(button('New rule')).toBeDisabled();
  for (const name of ['Edit', 'Disable', 'Delete']) expect(button(`${name} Device offline`)).toBeDisabled();
});

it('runs no correlation, and adds no rule for it', async () => {
  open(<IncidentsPage />, '/incidents');
  await waitFor(() => expect(button('New rule')).toBeDisabled());
  expect(button('Run correlation')).toBeDisabled();
});

it('runs no correlation from the alerts page either', async () => {
  open(<AlertsPage />, '/alerts');
  expect(await screen.findByRole('button', { name: 'Correlate' })).toBeDisabled();
});

it('changes the service level policy of a site where it may write, not of another', async () => {
  const user = open(<SLAPage />, '/sla');
  await user.click(await screen.findByText('HQ campus health'));
  const edit = within(await screen.findByRole('dialog')).getByRole('button', { name: 'Edit thresholds' });
  expect(edit).toBeEnabled();
  act(() => useAuthStore.setState((s) => ({ user: { ...s.user!, site_access: { [demoIds.hq]: 'read', [demoIds.branch]: 'write' } } })));
  expect(edit).toBeDisabled();
});

it('changes the credential of a site only where it may write', async () => {
  api.defaults.adapter = async (config) => {
    const reply = await demoAxiosAdapter(config);
    if (!/^\/credentials\/?$/.test(String(config.url))) return reply;
    const [first] = reply.data as object[];
    return { ...reply, data: [{ ...first, id: 'a', name: 'hq-login', site_id: demoIds.hq }, { ...first, id: 'b', name: 'branch-login', site_id: demoIds.branch }] };
  };
  const user = open(<CredentialsPage />, '/credentials');
  await screen.findByText('hq-login');
  for (const [name, enabled] of [['hq-login', true], ['branch-login', false]] as const) {
    await user.click(button(`Actions for ${name}`));
    for (const action of ['Edit', 'Test', 'Delete']) {
      const item = await screen.findByRole('menuitem', { name: action });
      if (enabled) expect(item).not.toHaveAttribute('aria-disabled', 'true');
      else expect(item).toHaveAttribute('aria-disabled', 'true');
    }
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('menu')).not.toBeInTheDocument());
  }
});

it('offers changes to roles only with the permission for them', async () => {
  open(<RolesPage />, '/roles', null, ['role:read']);
  await waitFor(() => expect(button('Create role')).toBeDisabled());
  const note = 'Your access lets you view this page, but not change anything on it.';
  expect(screen.getByText(note)).toBeInTheDocument();
  // An organization admin manages roles by that role alone; the single permissions are not in its list.
  act(() => useAuthStore.setState((s) => ({ user: { ...s.user!, role: 'org_admin', is_org_admin: true } })));
  expect(button('Create role')).toBeEnabled();
  expect(screen.queryByText(note)).not.toBeInTheDocument();
});

it('sends no ping from a gateway of a site where it may only look', async () => {
  const idle = { mutate: vi.fn(), isPending: false } as never;
  const user = open(<GatewayDiagnosticsTab ping={idle} traceroute={idle} dnsLookup={idle} showConnections={false} />, '/firewall', { [demoIds.hq]: 'read' });
  await user.type(screen.getByRole('textbox'), '192.0.2.1');
  for (const name of ['Ping', 'Traceroute', 'DNS lookup']) expect(button(name)).toBeDisabled();
  act(() => useAuthStore.setState((s) => ({ user: { ...s.user!, site_access: { [demoIds.hq]: 'write' } } })));
  for (const name of ['Ping', 'Traceroute', 'DNS lookup']) expect(button(name)).toBeEnabled();
});

it('changes nothing for an account that is not limited to sites', async () => {
  open(<ConfigTemplatesPage />, '/templates', null);
  await screen.findByText('Org baseline');
  for (const name of ['Org baseline', 'Branch uplink policy', 'HQ wireless']) expect(button(`Edit ${name}`)).toBeEnabled();
});
