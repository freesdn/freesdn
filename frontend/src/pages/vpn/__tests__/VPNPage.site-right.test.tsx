// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The VPN settings of a site and a tunnel between two sites belong to those sites: the server takes a change only with
 * "write" there, for a tunnel at both ends (vpn.py `_verify_site_org`, vpn_orchestration.py `_assert_tunnel_sites`).
 * The page asked only for "write" at any site, so an account that may look at the branch could open its settings, fill
 * them in and be refused at Save, and every button of the tunnel to it ended in a 403.
 */
import { screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoIds } from '@/demo/identity';
import { api } from '@/lib/api/client';
import type { SiteAccess } from '@/lib/siteAccess';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

vi.setConfig({ testTimeout: 20_000 });
const WAIT = { timeout: 15_000 };
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
  useSiteStore.setState({ selectedSiteId: null });
});
afterEach(() => { api.defaults.adapter = oldAdapter; useAuthStore.setState({ user: oldUser }); });

const signIn = (site_access: SiteAccess, permissions = ['vpn:read', 'vpn:write']) => useAuthStore.setState({
  user: { id: 'u1', email: 'op@example.test', role: 'site_admin', permissions, site_access } as never,
});
const open = (tab: string) => renderWithProviders(<VPNPage />, { initialPath: `/vpn/${tab}`, routePath: '/vpn/:tab' });
// The smallest box around a text that holds a button too.
const card = (el: HTMLElement) => {
  let box: HTMLElement = el;
  while (!within(box).queryAllByRole('button').length) box = box.parentElement as HTMLElement;
  return within(box);
};
const HQ_WRITE = { [demoIds.hq]: 'write', [demoIds.branch]: 'read' } as SiteAccess;
const SITE_NOTE = 'You can only view this site.';
const TUNNEL_NOTE = 'You need write access at both sites to change this tunnel.';

it('site settings: only at a site where the account may write, and the others say why', async () => {
  signIn(HQ_WRITE);
  open('sites');
  const hq = card(await screen.findByText('HQ Campus', undefined, WAIT));
  expect(hq.getByRole('button', { name: /^Configure VPN: / })).toBeEnabled();
  expect(hq.queryByText(SITE_NOTE)).not.toBeInTheDocument();
  const branch = card(screen.getByText('Branch Office'));
  expect(branch.getByRole('button', { name: /^Configure VPN: / })).toBeDisabled();
  expect(branch.getByText(SITE_NOTE)).toBeInTheDocument();
});

const tunnelButtons = async () => {
  const removes = await screen.findAllByRole('button', { name: /^Tear down tunnel: / }, WAIT);
  const changes = screen.getAllByRole('button', { name: /^(Disable|Enable): / });
  return [...removes, ...changes] as HTMLButtonElement[];
};

it('tunnels: no change to one whose other end the account may only view', async () => {
  signIn(HQ_WRITE);
  open('tunnels');
  expect((await tunnelButtons()).filter((b) => !b.disabled)).toEqual([]);
  expect(screen.getAllByText(TUNNEL_NOTE).length).toBeGreaterThan(0);
});

it.each([
  ['write at every site', { [demoIds.hq]: 'write', [demoIds.branch]: 'write', [demoIds.dc]: 'write' } as SiteAccess],
  ['the whole organization', null],
])('tunnels and sites stay open to %s', async (_name, access) => {
  signIn(access);
  open('tunnels');
  expect((await tunnelButtons()).filter((b) => b.disabled)).toEqual([]);
  expect(screen.queryByText(TUNNEL_NOTE)).not.toBeInTheDocument();
});

it('an account that may only look reads one line at the top, not one on every card', async () => {
  signIn(null, ['vpn:read']);
  open('tunnels');
  expect((await tunnelButtons()).filter((b) => !b.disabled)).toEqual([]);
  expect(screen.queryByText(TUNNEL_NOTE)).not.toBeInTheDocument();
});
