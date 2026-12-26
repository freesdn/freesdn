// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A list page reads its list again after every change and on live events. One failed refresh replaced the whole page
 * with an error, and with it an open "Add" dialog and what was typed in it. The page stays now and says that the
 * list is old; only a first read that failed shows the error.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { act, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import type { ReactElement } from 'react';

import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api';
import AgentsPage from '@/pages/agents/AgentsPage';
import ControllersPage from '@/pages/controllers/ControllersPage';
import CredentialsPage from '@/pages/credentials/CredentialsPage';
import DevicesPage from '@/pages/devices/DevicesPage';
import DriversPage from '@/pages/drivers/DriversPage';
import BulkOperationsPage from '@/pages/enterprise/bulk-ops/BulkOperationsPage';
import IncidentsPage from '@/pages/enterprise/incidents/IncidentsPage';
import LifecyclePage from '@/pages/enterprise/lifecycle/LifecyclePage';
import ReconciliationPage from '@/pages/enterprise/reconciliation/ReconciliationPage';
import SiteGroupsPage from '@/pages/enterprise/site-groups/SiteGroupsPage';
import ConfigTemplatesPage from '@/pages/enterprise/templates/ConfigTemplatesPage';
import IntegrationsPage from '@/pages/integrations/IntegrationsPage';
import VlansPage from '@/pages/network/VlansPage';
import RolesPage from '@/pages/roles/RolesPage';
import PluginsPage from '@/pages/settings/PluginsPage';
import SitesPage from '@/pages/sites/SitesPage';
import UsersPage from '@/pages/users/UsersPage';
import WebhooksPage from '@/pages/webhooks/WebhooksPage';
import { useAuthStore } from '@/stores/authStore';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

const oldAdapter = api.defaults.adapter;
let down = false;
beforeEach(() => {
  down = false;
  useAuthStore.setState({ user: makeUser({ is_superuser: true, role: 'super_admin' }), isAuthenticated: true });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!down) return demoAxiosAdapter(config);
    const response = { data: { error: { code: 503, message: 'x' } }, status: 503, statusText: '', headers: {}, config } as AxiosResponse;
    throw new AxiosError('x', 'ERR', config, {}, response);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const NOTE = /^Could not refresh\./;
const PAGES: Array<[string, ReactElement]> = [
  ['agents', <AgentsPage />], ['controllers', <ControllersPage />], ['credentials', <CredentialsPage />],
  ['devices', <DevicesPage />], ['drivers', <DriversPage />], ['bulk operations', <BulkOperationsPage />],
  ['lifecycle', <LifecyclePage />], ['reconciliation', <ReconciliationPage />], ['templates', <ConfigTemplatesPage />],
  ['integrations', <IntegrationsPage />], ['VLANs', <VlansPage />], ['roles', <RolesPage />], ['plugins', <PluginsPage />],
  ['incidents', <IncidentsPage />], ['groups', <SiteGroupsPage />],
  ['sites', <SitesPage />], ['users', <UsersPage />], ['webhooks', <WebhooksPage />],
];

it.each(PAGES)('the %s page keeps its list when a refresh fails, and says so', async (_what, page) => {
  const queryClient = makeTestQueryClient();
  renderWithProviders(page, { queryClient });
  await screen.findByRole('heading', { level: 1 });
  await act(async () => { await queryClient.refetchQueries(); });
  const buttons = screen.getAllByRole('button').length;

  down = true;
  await act(async () => { await queryClient.refetchQueries(); });
  expect((await screen.findAllByText(NOTE)).length).toBeGreaterThan(0);
  // The page itself is still there, not its header with an error under it.
  expect(screen.getAllByRole('button').length).toBeGreaterThanOrEqual(buttons);
});

it('what is typed in an open dialog survives a failed refresh of the list behind it', async () => {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<CredentialsPage />, { queryClient });
  await user.click(await screen.findByRole('button', { name: 'Add credential' }));
  const dialog = await screen.findByRole('dialog');
  const field = dialog.querySelector('input') as HTMLInputElement;
  await user.type(field, 'Core switches');
  // The list is there first: a refresh joins a first load that still runs, and that one does not fail.
  await act(async () => { await queryClient.refetchQueries(); });

  down = true;
  await act(async () => { await queryClient.refetchQueries(); });
  await screen.findAllByText(NOTE);
  expect(document.contains(field)).toBe(true);
  expect(field).toHaveValue('Core switches');
});
