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
const ADMIN_NOTE = 'Only an organization administrator can reboot or halt this gateway.';
const EXPORT_NOTE = 'Only a super administrator can download the configuration, because it holds the secrets of the gateway.';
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
  await userEvent.click(screen.getAllByRole('button', { name: /^Actions for/ })[0]);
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
  // The rest of the page is usable, so each of the three says who may press it.
  expect(screen.getByText(ADMIN_NOTE)).toBeInTheDocument();
  expect(screen.getByText(EXPORT_NOTE)).toBeInTheDocument();
});

it('an OPNsense for a site admin: the Backups tab says who may export the configuration', async () => {
  signInAs('site_admin', ['firewall:*', 'network:*', 'controller:*', 'firewall.view', 'firewall.manage_rules']);
  gateway(firewallDemoIds.gwOpnsense, 'backups');
  expect(await screen.findByText(EXPORT_NOTE, undefined, WAIT)).toBeInTheDocument();
  expectDisabled(['Export configuration']);
});

it('an OPNsense for a super admin: nothing is off, so no note', async () => {
  signInAs('super_admin', ['*', 'controller:write', 'firewall.manage_rules', 'firewall.admin']);
  gateway(firewallDemoIds.gwOpnsense, 'system');
  expect(await screen.findByRole('button', { name: 'Halt' }, WAIT)).toBeEnabled();
  expect(screen.queryByText(ADMIN_NOTE)).not.toBeInTheDocument();
  expect(screen.queryByText(EXPORT_NOTE)).not.toBeInTheDocument();
});

it.each([
  ['mtk-firmware', 'Install + reboot', 'Only an organization administrator can download or install an update.'],
  ['mtk-backup', /^Download:/, EXPORT_NOTE],
])('a MikroTik for a site admin: %s says who may use what is off', async (tab, name, note) => {
  signInAs('site_admin', ['firewall:*', 'network:*', 'controller:*', 'firewall.view', 'firewall.manage_rules']);
  gateway(firewallDemoIds.gwMikrotik, tab);
  await screen.findAllByRole('button', { name }, WAIT);
  expectDisabled([name]);
  expect(screen.getByText(note)).toBeInTheDocument();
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
  await screen.findAllByRole('button', { name: /^Delete:/ }, WAIT);
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['New rule', /^Delete:/]);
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

