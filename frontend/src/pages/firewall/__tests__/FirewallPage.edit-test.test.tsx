// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Test connection" in the Edit gateway dialog. The saved-gateway test takes only Verify SSL (a stored credential is
 * never sent to a new address), so a changed host was silently ignored and the test of the OLD address read as a
 * success for the new one. The dialog also showed the last result of whichever gateway was tested before.
 * API responses are doubles; nothing reaches a device.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import FirewallPage from '../FirewallPage';
import { gatewayApi, systemApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: {
      getAll: vi.fn(), getSummary: vi.fn().mockResolvedValue({ data: null }), create: vi.fn(), update: vi.fn(),
      delete: vi.fn(), triggerSync: vi.fn(), testConnection: vi.fn(), testExisting: vi.fn(),
    },
    firewallApi: {
      getRules: vi.fn().mockResolvedValue({ data: [] }),
      getNATRules: vi.fn().mockResolvedValue({ data: [] }),
      getVPNTunnels: vi.fn().mockResolvedValue({ data: [] }),
      getVPNStats: vi.fn().mockResolvedValue({ data: {} }),
      getAlerts: vi.fn().mockResolvedValue({ data: [] }),
      getAlertStats: vi.fn().mockResolvedValue({ data: {} }),
      getLogs: vi.fn().mockResolvedValue({ data: [] }),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
    systemApi: { getSyncIntervals: vi.fn() },
  };
});

const testExisting = vi.mocked(gatewayApi.testExisting);
const testConnection = vi.mocked(gatewayApi.testConnection);

const gateway = (vendor: string, name = `Edge ${vendor}`) => ({
  id: `gw-${name}`, org_id: 'org-1', name, vendor, host: 'edge.example.test', port: 443, verify_ssl: true,
  has_credentials: true, sync_enabled: true, sync_interval_seconds: 900, sync_status: 'success', is_online: true,
  settings: {}, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
});

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  testExisting.mockResolvedValue({ data: { success: true, message: 'Answered at the saved address' } } as never);
  testConnection.mockResolvedValue({ data: { success: true, message: 'Answered at the new address' } } as never);
  vi.mocked(systemApi.getSyncIntervals).mockRejectedValue(new Error('404'));
});

function show(...gateways: unknown[]) {
  vi.mocked(gatewayApi.getAll).mockResolvedValue({ data: gateways } as never);
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
}

async function rowAction(user: ReturnType<typeof userEvent.setup>, name: string, action: string) {
  const cell = await waitFor(() => {
    const found = screen.getAllByText(name).find((el) => el.closest('tr'));
    expect(found).toBeTruthy();
    return found!;
  });
  await user.click(within(cell.closest('tr') as HTMLElement).getByRole('button', { name: 'More actions' }));
  await user.click(await screen.findByRole('menuitem', { name: action }));
}

async function openEdit(user: ReturnType<typeof userEvent.setup>, name: string) {
  await rowAction(user, name, 'Edit gateway');
  return within(await screen.findByRole('dialog'));
}

describe('Edit gateway: Test connection', () => {
  it('tests the saved address with the stored credentials, and sends only Verify SSL', async () => {
    const user = userEvent.setup();
    show(gateway('opnsense'));
    const dialog = await openEdit(user, 'Edge opnsense');
    await user.click(dialog.getByRole('checkbox', { name: 'Verify SSL certificate' }));
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    await waitFor(() => expect(testExisting).toHaveBeenCalledWith('gw-Edge opnsense', { verify_ssl: false }));
    expect(testConnection).not.toHaveBeenCalled();
    expect(await dialog.findByText('Answered at the saved address')).toBeInTheDocument();
  });

  it('does not test the old address for a new one: it asks for the full credentials first', async () => {
    const user = userEvent.setup();
    show(gateway('opnsense'));
    const dialog = await openEdit(user, 'Edge opnsense');
    const host = dialog.getByLabelText(/Host/);
    await user.clear(host);
    await user.type(host, '192.0.2.44');
    const button = dialog.getByRole('button', { name: 'Test connection' });
    expect(button).toBeDisabled();
    expect(dialog.getByText(/To test a new address, type the full credentials/)).toBeInTheDocument();
    await user.type(dialog.getByLabelText('API secret'), 'synthetic-secret');
    expect(button).toBeDisabled();
    await user.type(dialog.getByLabelText('API key'), 'synthetic-key');
    expect(button).toBeEnabled();
    await user.click(button);
    await waitFor(() => expect(testConnection).toHaveBeenCalledWith({
      vendor: 'opnsense', host: '192.0.2.44', port: 443, verify_ssl: true,
      api_key: 'synthetic-key', api_secret: 'synthetic-secret',
    }, false));
    expect(testExisting).not.toHaveBeenCalled();
    expect(await dialog.findByText('Answered at the new address')).toBeInTheDocument();
  });

  it('tests new credentials typed for the saved address, not the stored ones', async () => {
    const user = userEvent.setup();
    show(gateway('mikrotik'));
    const dialog = await openEdit(user, 'Edge mikrotik');
    await user.type(dialog.getByLabelText('Username'), 'fixture-operator');
    await user.type(dialog.getByLabelText('Password'), 'fixture-password');
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    await waitFor(() => expect(testConnection).toHaveBeenCalledWith({
      vendor: 'mikrotik', host: 'edge.example.test', port: 443, verify_ssl: true,
      username: 'fixture-operator', password: 'fixture-password',
    }, false));
    expect(testExisting).not.toHaveBeenCalled();
  });

  it('forgets a result once the form no longer says what was tested', async () => {
    const user = userEvent.setup();
    show(gateway('opnsense'));
    const dialog = await openEdit(user, 'Edge opnsense');
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    expect(await dialog.findByText('Answered at the saved address')).toBeInTheDocument();
    await user.type(dialog.getByLabelText(/Host/), '2');
    expect(dialog.queryByText('Answered at the saved address')).not.toBeInTheDocument();
  });

  it('does not show the result of another gateway, nor an old one of this gateway', async () => {
    const user = userEvent.setup();
    show(gateway('opnsense', 'Edge A'), gateway('opnsense', 'Edge B'));
    await rowAction(user, 'Edge A', 'Test connection');
    await waitFor(() => expect(testExisting).toHaveBeenCalledOnce());
    let dialog = await openEdit(user, 'Edge B');
    expect(dialog.queryByText('Answered at the saved address')).not.toBeInTheDocument();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    dialog = await openEdit(user, 'Edge A');
    expect(dialog.queryByText('Answered at the saved address')).not.toBeInTheDocument();
  });
});

describe('Edit gateway: connection fields', () => {
  it.each([
    ['an older server', null, /unless the server is set up differently/],
    ['a server that tells it', { controller_min_seconds: 600, gateway_min_seconds: 1800 }, /shortest interval is 1,800 seconds \(30m\)/],
  ])('names the shortest sync interval: %s', async (_name, floors, help) => {
    if (floors) vi.mocked(systemApi.getSyncIntervals).mockResolvedValue({ data: floors } as never);
    const user = userEvent.setup();
    show(gateway('opnsense'));
    const dialog = await openEdit(user, 'Edge opnsense');
    expect(await dialog.findByText(help)).toBeInTheDocument();
  });

  it('warns when Verify SSL is off, as the Add dialog does', async () => {
    const user = userEvent.setup();
    show(gateway('opnsense'));
    const dialog = await openEdit(user, 'Edge opnsense');
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
    await user.click(dialog.getByRole('checkbox', { name: 'Verify SSL certificate' }));
    expect(dialog.getByRole('alert')).toHaveTextContent(/Certificate verification is disabled/);
  });

  it('suggests the port an empty box sends, also for MikroTik', async () => {
    const user = userEvent.setup();
    show(gateway('mikrotik'));
    const dialog = await openEdit(user, 'Edge mikrotik');
    expect(dialog.getByLabelText('Port')).toHaveAttribute('placeholder', '443');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await user.click(screen.getAllByRole('button', { name: 'Add gateway' })[0]);
    const add = within(await screen.findByRole('dialog'));
    await user.click(add.getByRole('combobox', { name: 'Firewall software' }));
    await user.click(await screen.findByRole('option', { name: /MikroTik/ }));
    expect(add.getByLabelText('Port')).toHaveAttribute('placeholder', '443');
  });

  it("shows what the server adds to a test that passed, also from the gateway's menu", async () => {
    const user = userEvent.setup();
    const lacks = 'Connection successful, but this API key lacks the OPNsense right "Diagnostics: Configuration History".';
    testExisting.mockResolvedValue({ data: { success: true, message: lacks } } as never);
    show(gateway('opnsense'));
    await rowAction(user, 'Edge opnsense', 'Test connection');
    expect(await screen.findByText(new RegExp('lacks the OPNsense right'))).toBeInTheDocument();
  });
});
