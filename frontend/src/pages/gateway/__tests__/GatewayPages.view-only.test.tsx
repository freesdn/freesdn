// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Orchestration for accounts that may not change it: every button was usable and ended in a 403. The server asks for
 * one permission per part (gateway.manage_vlans, .distribute, .import, .drift).
 */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/identity';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { expectDisabled, signInAs, VIEW_ONLY_NOTE } from '@/pages/voip/__tests__/viewOnly';
import GatewayPage from '../GatewayPage';
import ImportWizardPage from '../ImportWizardPage';

const WAIT = { timeout: 15_000 };
const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  signInAs('viewer', ['gateway.view']);
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldAuth);
  useSiteStore.setState({ selectedSiteId: null });
});

const open = (tab: string) => renderWithProviders(<GatewayPage />, {
  initialPath: `/firewall/orchestration/${tab}`, routePath: '/firewall/orchestration/*',
});

it('a viewer can add no VLAN', async () => {
  open('vlans');
  await screen.findByRole('button', { name: 'Create VLAN' }, WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Create VLAN']);
});

it('a site admin adds VLANs, but does not import or send them to devices', async () => {
  signInAs('site_admin', ['gateway.view', 'gateway.manage_vlans', 'gateway.drift']);
  open('reconciliation');
  await screen.findByRole('button', { name: 'Import from Brain' }, WAIT);
  expect(screen.queryByText(VIEW_ONLY_NOTE)).not.toBeInTheDocument();
  expectDisabled(['Import from Brain', 'Distribute to Limbs']);
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled();
});

// "Reapply" sends the VLAN to the devices again, which is a distribution.
it.each([
  [['gateway.view', 'gateway.drift'], false],
  [['gateway.view', 'gateway.drift', 'gateway.distribute'], true],
])('with %j a drift event can be reapplied: %s', async (permissions, allowed) => {
  signInAs('site_admin', permissions);
  open('drift');
  await userEvent.setup().click((await screen.findAllByRole('button', { name: 'More actions' }, WAIT))[0]);
  const items = await screen.findAllByRole('menuitem');
  expect(items.map((item) => item.getAttribute('aria-disabled') !== 'true')).toEqual([allowed, true, true]);
});

it('the import wizard says so before a site is chosen', async () => {
  renderWithProviders(<ImportWizardPage />, { initialPath: '/firewall/orchestration/import' });
  expect(await screen.findByText(VIEW_ONLY_NOTE, undefined, WAIT)).toBeInTheDocument();
  expectDisabled(['Start import']);
});
