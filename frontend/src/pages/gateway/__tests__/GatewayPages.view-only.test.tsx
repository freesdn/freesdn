// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Orchestration for accounts that may not change it: every button was usable and ended in a 403. The server asks for
 * one permission per part (gateway.manage_vlans, .distribute, .import, .drift).
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AxiosResponse } from 'axios';
import { canonicalVlans, distributions, driftEvents } from '@/demo/gatewayOrchFixtures';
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
  await screen.findByRole('button', { name: 'Import from brain' }, WAIT);
  expect(screen.queryByText(VIEW_ONLY_NOTE)).not.toBeInTheDocument();
  expectDisabled(['Import from brain', 'Distribute to limbs']);
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled();
});

// "Reapply" sends the VLAN to the devices again, which is a distribution.
it.each([
  [['gateway.view', 'gateway.drift'], false],
  [['gateway.view', 'gateway.drift', 'gateway.distribute'], true],
])('with %j a drift event can be reapplied: %s', async (permissions, allowed) => {
  signInAs('site_admin', permissions);
  open('drift');
  await userEvent.setup().click((await screen.findAllByRole('button', { name: /^Actions for / }, WAIT))[0]);
  const items = await screen.findAllByRole('menuitem');
  expect(items.map((item) => item.getAttribute('aria-disabled') !== 'true')).toEqual([allowed, true, true]);
});

// An operator holds gateway.drift, so the page has no view-only note; the buttons of the other tabs were off without a word.
it.each([
  ['vlans', ['gateway.view', 'gateway.drift'], true],
  ['templates', ['gateway.view', 'gateway.drift'], true],
  ['reconciliation', ['gateway.view', 'gateway.manage_vlans', 'gateway.drift'], true],
  ['templates', ['gateway.view', 'gateway.manage_vlans'], false],
  ['nat', ['gateway.view', 'gateway.drift'], false],
])('%s with %j says that some actions are off: %s', async (tab, permissions, said) => {
  signInAs('operator', permissions);
  open(tab);
  await screen.findByRole('tab', { selected: true }, WAIT);
  expect(screen.queryByText(VIEW_ONLY_NOTE)).not.toBeInTheDocument();
  expect(screen.queryAllByText('Your access does not include the actions that are off.')).toHaveLength(said ? 1 : 0);
});

it('the import wizard says so before a site is chosen', async () => {
  renderWithProviders(<ImportWizardPage />, { initialPath: '/firewall/orchestration/import' });
  expect(await screen.findByText(VIEW_ONLY_NOTE, undefined, WAIT)).toBeInTheDocument();
  expectDisabled(['Start import']);
});

/** The same thing at both sites: the first row is HQ's, the second the branch's. */
function answerWithBothSites() {
  const pair = (row: object) => [demoIds.hq, demoIds.branch].map((site_id, i) => ({ ...row, id: `row-${i}`, site_id }));
  const lists: Record<string, object[]> = {
    '/firewall/vlans': pair(canonicalVlans[0]),
    '/firewall/drift/events': pair({ ...driftEvents[1], resolution: 'pending' }),
    '/firewall/distribution': pair({ ...distributions[2], status: 'failed' }),
  };
  api.defaults.adapter = async (config) => {
    const items = config.method === 'get' ? lists[String(config.url).split('?')[0].replace(/\/$/, '')] : undefined;
    if (!items) return demoAxiosAdapter(config);
    return { config, status: 200, statusText: 'OK', headers: {}, data: { items, total: items.length, limit: 500, offset: 0 } } as AxiosResponse;
  };
}

/**
 * With all sites on screen the rows belong to different sites, and the server asks for the row's own
 * (`assert_can_access_site`). Every row was open as soon as the account could write at one of them.
 */
describe('all sites on screen, for an account that may change one of two', () => {
  beforeEach(() => {
    signInAs('site_admin', ['gateway.view', 'gateway.manage_vlans', 'gateway.drift', 'gateway.distribute']);
    useAuthStore.setState((st) => ({ user: { ...st.user!, site_access: { [demoIds.hq]: 'write', [demoIds.branch]: 'read' } } }));
    useSiteStore.setState({ selectedSiteId: null });
    answerWithBothSites();
  });

  it.each(['vlans', 'drift'])('%s: only the row of its own site can be changed', async (tab) => {
    const user = userEvent.setup();
    open(tab);
    const usable = async (row: number) => {
      await user.click((await screen.findAllByRole('button', { name: /^Actions for / }, WAIT))[row]);
      const items = (await screen.findAllByRole('menuitem')).map((i) => i.getAttribute('aria-disabled') !== 'true');
      await user.keyboard('{Escape}');
      await waitFor(() => expect(screen.queryByRole('menuitem')).not.toBeInTheDocument());
      return items;
    };
    expect(await usable(0)).toEqual([true, true, true]);
    expect(await usable(1)).toEqual([false, false, false]);
  });

  it.each(['vlans', 'drift'])('%s: the menu of the other row says why it is off', async (tab) => {
    const user = userEvent.setup();
    open(tab);
    const said = async (row: number) => {
      await user.click((await screen.findAllByRole('button', { name: /^Actions for / }, WAIT))[row]);
      const found = within(await screen.findByRole('menu')).queryByText('Your access does not include the actions that are off.') !== null;
      await user.keyboard('{Escape}');
      await waitFor(() => expect(screen.queryByRole('menu')).not.toBeInTheDocument());
      return found;
    };
    expect([await said(0), await said(1)]).toEqual([false, true]);
  });

  it('distribution: only the run of its own site can be retried or rolled back', async () => {
    open('distribution');
    const usable = (await screen.findAllByRole('button', { name: /^(Retry|Rollback) / }, WAIT)).map((b) => !(b as HTMLButtonElement).disabled);
    expect(usable).toEqual([true, true, false, false]);
  });

  it.each(['vlans', 'drift'])('%s: a row says which site it is about', async (tab) => {
    open(tab);
    expect(await screen.findByRole('cell', { name: 'HQ Campus' }, WAIT)).toBeInTheDocument();
    expect(screen.getByRole('cell', { name: 'Branch Office' })).toBeInTheDocument();
  });
});
