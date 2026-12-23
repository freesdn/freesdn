// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The gateway pages for an account that may only look: every change button was usable and ended in a 403. The server
 * takes changes with firewall.manage_rules (reboot and halt: firewall.admin; MikroTik and UniFi: network:write).
 */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { firewallDemoIds } from '@/demo/fixtures';
import { demoIds } from '@/demo/identity';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { expectDisabled, signInAs, VIEW_ONLY_NOTE } from '@/pages/voip/__tests__/viewOnly';
import AddGatewayPage from '../AddGatewayPage';
import FirewallPage from '../FirewallPage';
import GatewayDetailPage from '../GatewayDetailPage';
import UniFiControllerPage from '../UniFiControllerPage';

const WAIT = { timeout: 15_000 };
const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
  useSiteStore.setState({ selectedSiteId: null });
  signInAs('viewer', ['firewall.view', 'firewall:read', 'network:read']);
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldAuth);
});

const gateway = (id: string, tab: string) => renderWithProviders(<GatewayDetailPage />, {
  initialPath: `/firewall/gateways/${id}/${tab}`, routePath: '/firewall/gateways/:id/:tab',
});

it('the list: nothing to add, edit, sync or delete, while a gateway can still be tested', async () => {
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
  await screen.findByText('HQ Edge (OPNsense CARP pair)', undefined, WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Add gateway']);
  await userEvent.click(screen.getAllByRole('button', { name: 'More actions' })[0]);
  await screen.findByRole('menuitem', { name: 'View details' });
  expectDisabled(['Edit gateway', 'Sync now', 'Delete'], 'menuitem');
  expect(screen.getByRole('menuitem', { name: 'Test connection' })).not.toHaveAttribute('aria-disabled', 'true');
});

it('adding: the page says so before anything is typed', async () => {
  renderWithProviders(<AddGatewayPage />, { initialPath: '/firewall/gateways/add' });
  expect(await screen.findByText(VIEW_ONLY_NOTE, undefined, WAIT)).toBeInTheDocument();
});

it('an OPNsense: no rule to add, edit or delete, no sync, no reboot', async () => {
  gateway(firewallDemoIds.gwOpnsense, 'rules');
  await screen.findByRole('button', { name: 'Push rule' }, WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Push rule', 'Sync', 'Reboot']);
});

it('an OPNsense for a site admin: rules and sync, but not reboot, halt or the configuration file', async () => {
  signInAs('site_admin', ['firewall:*', 'network:*', 'controller:*', 'firewall.view', 'firewall.manage_rules']);
  gateway(firewallDemoIds.gwOpnsense, 'system');
  await screen.findByRole('button', { name: 'Download config' }, WAIT);
  expect(screen.queryByText(VIEW_ONLY_NOTE)).not.toBeInTheDocument();
  expectDisabled(['Download config', 'Reboot', 'Halt']);
  expect(screen.getByRole('button', { name: 'Sync' })).toBeEnabled();
});

it('a MikroTik: no change to stage', async () => {
  gateway(firewallDemoIds.gwMikrotik, 'dns');
  await screen.findByRole('button', { name: 'Add entry' }, WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Add entry', 'Sync', /^Edit/, /^Delete/]);
});

it('a MikroTik with no entry yet: the empty list offers none to add either', async () => {
  api.defaults.adapter = async (config) => {
    const answer = await demoAxiosAdapter(config);
    return /gateway-mikrotik-dns\/.*static/.test(String(config.url)) ? { ...answer, data: [] } : answer;
  };
  gateway(firewallDemoIds.gwMikrotik, 'dns');
  await screen.findByText('No static DNS entries', undefined, WAIT);
  expectDisabled(['Add entry']);
});

it('an OpenWrt: no rule to add or delete', async () => {
  gateway(firewallDemoIds.gwOpenwrt, 'openwrt?sub=firewall');
  await screen.findAllByRole('button', { name: 'Delete' }, WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['New rule', 'Delete']);
});

it('a UniFi controller: no change to stage', async () => {
  renderWithProviders(<UniFiControllerPage />, {
    initialPath: `/firewall/unifi/${demoIds.unifi}`, routePath: '/firewall/unifi/:id',
  });
  expect(await screen.findByText(VIEW_ONLY_NOTE, undefined, WAIT)).toBeInTheDocument();
  await userEvent.click(screen.getByRole('tab', { name: 'DNS' }));
  await screen.findByRole('button', { name: /^Stage/ }, WAIT);
  expectDisabled([/^Stage/]);
});
