// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The phone and PBX pages for an account that may only look: every change button was usable and ended in a 403. The
 * server takes changes with voip.manage_phones (ring groups: voip.manage_extensions).
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import DiscoveryPage from '../DiscoveryPage';
import ExtensionsPage from '../ExtensionsPage';
import FleetDashboardPage from '../FleetDashboardPage';
import PBXDetailPage from '../PBXDetailPage';
import PBXPage from '../PBXPage';
import PhoneDetailPage from '../PhoneDetailPage';
import PhonesListPage from '../PhonesListPage';
import TemplatesPage from '../TemplatesPage';
import VoicemailPage from '../VoicemailPage';
import { fakeApi } from './fakeApi';
import { expectDisabled, signInAs, VIEW_ONLY_NOTE } from './viewOnly';

const PBX_ID = 'cccccccc-1111-4222-8333-444455556670';
const PHONE_ID = '7a1b2c3d-1111-4222-8333-444455556668';
const phone = {
  id: PHONE_ID, name: 'Front desk', ip_address: '198.51.100.22', mac_address: '02:0b:82:00:00:03', vendor: 'grandstream', status: 'online',
  lifecycle_state: 'managed', extension_id: 'e1', pbx_id: PBX_ID, settings: {},
};
const pbx = { id: PBX_ID, name: 'Lab PBX', pbx_type: 'freepbx', ip_address: '192.0.2.60', api_port: 443, sip_port: 5060, is_active: true };
const list = (...rows: unknown[]) => ({ items: rows, total: rows.length });

const { sent, writes } = fakeApi(({ path }) => {
  if (path === '/voip/phones') return list(phone);
  if (path === `/voip/phones/${PHONE_ID}`) return phone;
  if (path === '/voip/pbx') return list(pbx);
  if (path === `/voip/pbx/${PBX_ID}`) return pbx;
  if (path === `/voip/pbx/${PBX_ID}/dashboard`) return { pbx_id: PBX_ID, name: 'Lab PBX', pbx_type: 'freepbx', status: 'online', ami_connected: true, needs_reload: true };
  if (path === `/voip/pbx/${PBX_ID}/extensions` || path === '/voip/extensions') return list({ id: 'e1', extension_number: '101', display_name: 'Alice', is_active: true, settings: {} });
  if (path.startsWith('/gateway-freepbx-')) return [];
  if (path === '/voip/templates') return list({ id: 't1', name: 'HQ desk phone', vendor: 'grandstream' });
  if (path === '/voip/discovery/scans') return list({ id: 's1', subnet: '192.0.2.0/24', status: 'completed', devices_found: 0 });
  if (path === '/voip/voicemails') return list({ id: 'v1', caller_id: '102', is_read: false, created_at: '2026-12-01T10:00:00Z' });
  return undefined;
});

beforeEach(() => signInAs('viewer', ['voip.view', 'voip.view_calls']));

it('phones: nothing to add, link, select or change', async () => {
  renderWithProviders(<PhonesListPage />);
  await screen.findByText('Front desk');
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  expectDisabled(['Add phone', 'Auto-link to PBX']);
  await userEvent.click(screen.getByRole('button', { name: 'Actions for Front desk' }));
  await screen.findByRole('menuitem', { name: 'View details' });
  expectDisabled(['Re-provision', 'Maintenance mode', 'Decommission', 'Delete'], 'menuitem');
  expect(screen.getByRole('menuitem', { name: 'View details' })).not.toHaveAttribute('aria-disabled', 'true');
});

it('phone: no provisioning, lifecycle or power action', async () => {
  renderWithProviders(<PhoneDetailPage />, { initialPath: `/voip/phones/${PHONE_ID}/actions`, routePath: '/voip/phones/:id/:tab' });
  await screen.findByRole('button', { name: 'Reboot phone' });
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Provision', 'Enter maintenance mode', 'Decommission device', 'Push SIP config from PBX', 'Re-provision config', 'Reboot phone', 'Move to site', 'Factory reset']);
});

it('fleet dashboard: no phone to add', async () => {
  renderWithProviders(<FleetDashboardPage />);
  expect(await screen.findByRole('button', { name: 'Add phone' })).toBeDisabled();
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
});

it('PBX systems: nothing to add, sync or delete', async () => {
  renderWithProviders(<PBXPage />);
  await screen.findByText('Lab PBX');
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  expectDisabled(['Add PBX']);
  await userEvent.click(screen.getByRole('button', { name: 'Actions for Lab PBX' }));
  await screen.findByRole('menuitem', { name: 'View dashboard' });
  expectDisabled(['Sync now', 'Delete'], 'menuitem');
});

it('one PBX: no config reload, extension or saved setting, and a refresh only reads', async () => {
  const open = (tab: string) => renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/${tab}`, routePath: '/voip/pbx/:id/:tab' });
  const extensions = open('extensions');
  await screen.findByText('Alice');
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Create extension', 'Test connection', 'Apply config', 'Delete 101']);
  const dashboards = () => sent.filter((r) => r.path.endsWith('/dashboard')).length;
  const before = dashboards();
  await userEvent.click(screen.getAllByRole('button', { name: 'Refresh' })[0]);
  await waitFor(() => expect(dashboards()).toBeGreaterThan(before));
  expect(writes()).toEqual([]);
  extensions.unmount();
  open('settings');
  await screen.findByRole('button', { name: 'Delete PBX' });
  expectDisabled(['Save settings', 'Test connection', 'Delete PBX']);
});

it('extensions: a site admin edits extensions but not ring groups', async () => {
  const first = renderWithProviders(<ExtensionsPage />);
  await screen.findByText('Alice');
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
  expectDisabled(['Add ring group']);
  first.unmount();
  signInAs('site_admin', ['voip.view', 'voip.view_calls', 'voip.manage_phones']);
  renderWithProviders(<ExtensionsPage />);
  await screen.findByText('Alice');
  expect(screen.queryByText(VIEW_ONLY_NOTE)).not.toBeInTheDocument();
  expect(screen.queryAllByRole('checkbox')).not.toHaveLength(0);
  expectDisabled(['Add ring group']);
});

it('phone templates: none to create, edit or delete', async () => {
  renderWithProviders(<TemplatesPage />);
  await screen.findByText('HQ desk phone');
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['New template']);
  await userEvent.click(screen.getByRole('button', { name: 'More actions' }));
  await screen.findByRole('menuitem', { name: 'Edit' });
  expectDisabled(['Edit', 'Duplicate', 'Delete'], 'menuitem');
});

it('discovery: no scan to start or delete', async () => {
  renderWithProviders(<DiscoveryPage />);
  await screen.findByText('192.0.2.0/24');
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['New scan', 'Delete 192.0.2.0/24']);
  expect(screen.getByRole('button', { name: 'Results' })).toBeEnabled();
});

it('voicemail: no message to mark or delete', async () => {
  renderWithProviders(<VoicemailPage />);
  await screen.findByRole('button', { name: 'Mark as read' });
  expect(screen.getByText(VIEW_ONLY_NOTE)).toBeInTheDocument();
  expectDisabled(['Mark as read', 'Delete']);
});
