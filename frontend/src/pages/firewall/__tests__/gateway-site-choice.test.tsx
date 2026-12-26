// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The site of a gateway. An account limited to some sites must name one for a new gateway (gateway_service.py answers
 * 422 "site_id is required when your access is limited to specific sites"): the Add gateway page had no site to pick
 * and failed at its last button, and the Add dialog offered "No site". And the server keeps the site when an edit
 * sends none, so "No site" in the edit dialog said saved and changed nothing. API responses are doubles.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AddGatewayPage from '../AddGatewayPage';
import FirewallPage from '../FirewallPage';
import { gatewayApi } from '@/lib/api';
import type { SiteAccess } from '@/lib/siteAccess';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const sites = [{ id: 'site-1', name: 'Harbor' }, { id: 'site-2', name: 'Hilltop' }];
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const none = () => vi.fn().mockResolvedValue({ data: [] });
  return {
    ...actual,
    gatewayApi: {
      getAll: vi.fn(), getSummary: vi.fn().mockResolvedValue({ data: null }), create: vi.fn(), update: vi.fn(),
      testConnection: vi.fn(), testExisting: vi.fn(),
    },
    firewallApi: {
      getRules: none(), getNATRules: none(), getVPNTunnels: none(), getVPNStats: none(), getAlerts: none(),
      getAlertStats: none(), getLogs: none(),
    },
    sitesApiV2: { list: vi.fn(() => Promise.resolve({ data: { items: sites } })) },
    systemApi: { getSyncIntervals: vi.fn().mockRejectedValue(new Error('404')) },
  };
});

const oldUser = useAuthStore.getState().user;
const signIn = (site_access: SiteAccess) => useAuthStore.setState({
  user: { id: 'u1', email: 'op@example.test', role: 'operator', permissions: ['firewall.view', 'firewall.manage_rules'], site_access } as never,
});

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null, sites: sites as never });
  vi.mocked(gatewayApi.getAll).mockResolvedValue({ data: [] } as never);
  vi.mocked(gatewayApi.testConnection).mockResolvedValue({ data: { success: true, message: 'ok', hostname: 'edge-fw-01' } } as never);
  vi.mocked(gatewayApi.create).mockResolvedValue({ data: { id: 'new-gateway' } } as never);
});
afterEach(() => { useAuthStore.setState({ user: oldUser }); });

async function toLastStep(user: ReturnType<typeof userEvent.setup>) {
  renderWithProviders(<AddGatewayPage />, { initialPath: '/firewall/gateways/add' });
  await user.click(await screen.findByText('OPNsense'));
  fireEvent.change(screen.getByLabelText('Host / IP address'), { target: { value: 'gateway.example.test' } });
  fireEvent.change(screen.getByLabelText('API key'), { target: { value: 'fixture-key' } });
  fireEvent.change(screen.getByLabelText('API secret'), { target: { value: 'fixture-secret' } });
  await user.click(screen.getByRole('button', { name: /Next/ }));
  await user.click(await screen.findByRole('button', { name: /Test connection/ }));
  await screen.findByText('edge-fw-01');
  await user.click(screen.getByRole('button', { name: /Next/ }));
  await screen.findByLabelText('Gateway name');
}

it('the Add gateway page asks an account limited to sites for one it may write to', async () => {
  signIn({ 'site-1': 'write', 'site-2': 'read' });
  const user = userEvent.setup();
  await toLastStep(user);
  const add = screen.getByRole('button', { name: /Add gateway/ });
  expect(add).toBeDisabled();
  // The button was off without a word about the site.
  expect(screen.getByText('Your account is limited to certain sites. Choose the site of this gateway to add it.')).toBeInTheDocument();
  await user.click(screen.getByRole('combobox', { name: 'Site / location' }));
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['Harbor']);
  await user.click(screen.getByRole('option', { name: 'Harbor' }));
  await user.click(add);
  await waitFor(() => expect(gatewayApi.create).toHaveBeenCalledWith(expect.objectContaining({ site_id: 'site-1' }), false));
});

it('the Add gateway page starts on the site of the header, and an account of the whole organization needs none', async () => {
  useSiteStore.setState({ selectedSiteId: 'site-2' });
  const user = userEvent.setup();
  await toLastStep(user);
  const site = screen.getByRole('combobox', { name: 'Site / location (optional)' });
  expect(site).toHaveTextContent('Hilltop');
  expect(screen.queryByText(/Your account is limited to certain sites/)).not.toBeInTheDocument();
  await user.click(site);
  await user.click(await screen.findByRole('option', { name: 'No site' }));
  await user.click(screen.getByRole('button', { name: /Add gateway/ }));
  await waitFor(() => expect(gatewayApi.create).toHaveBeenCalledWith(expect.objectContaining({ site_id: undefined }), false));
});

it('the Add dialog offers an account limited to sites no gateway without one', async () => {
  signIn({ 'site-1': 'write' });
  const user = userEvent.setup();
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
  await user.click((await screen.findAllByRole('button', { name: /Add gateway/ }))[0]);
  const dialog = within(await screen.findByRole('dialog'));
  const site = await dialog.findByRole('combobox', { name: 'Site / location' });
  expect(dialog.getByText('Your account is limited to certain sites. Choose the site of this gateway to add it.')).toBeInTheDocument();
  await user.click(site);
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['Harbor']);
});

it.each([
  ['of a gateway with a site', 'site-1', ['Harbor', 'Hilltop'], undefined],
  ['of a gateway without one', undefined, ['No site', 'Harbor', 'Hilltop'], undefined],
  // The server answered a move to a site the account only reads with "Gateway not found".
  ['for an account that may write at one site', 'site-1', ['Harbor'], { 'site-1': 'write', 'site-2': 'read' } as SiteAccess],
])('the edit dialog offers only what the server saves: %s', async (_name, site_id, offered, access) => {
  if (access) signIn(access);
  vi.mocked(gatewayApi.getAll).mockResolvedValue({ data: [{
    id: 'gw-1', org_id: 'org-1', name: 'Edge one', vendor: 'opnsense', host: 'edge.example.test', port: 443, verify_ssl: true,
    has_credentials: true, sync_enabled: true, sync_interval_seconds: 900, sync_status: 'success', is_online: true, site_id,
    settings: {}, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
  }] } as never);
  const user = userEvent.setup();
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
  const row = (await screen.findAllByText('Edge one')).find((el) => el.closest('tr'))!.closest('tr') as HTMLElement;
  await user.click(within(row).getAllByRole('button').find((b) => b.getAttribute('aria-haspopup') === 'menu')!);
  await user.click(await screen.findByRole('menuitem', { name: 'Edit gateway' }));
  await user.click(await within(await screen.findByRole('dialog')).findByRole('combobox', { name: 'Site / location' }));
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(offered);
});
