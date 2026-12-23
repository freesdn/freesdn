// SPDX-License-Identifier: AGPL-3.0-only
/** Exercise real onboarding interactions; API responses and device I/O are doubles. */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import FirewallPage from '../FirewallPage';
import { gatewayApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders, fillIn } from '@/test-utils';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: {
      getAll: vi.fn().mockResolvedValue({ data: [] }),
      getSummary: vi.fn().mockResolvedValue({ data: null }),
      create: vi.fn(),
      update: vi.fn(),
      delete: vi.fn(),
      triggerSync: vi.fn(),
      testConnection: vi.fn(),
      testExisting: vi.fn(),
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
  };
});

const testConnection = vi.mocked(gatewayApi.testConnection);
const create = vi.mocked(gatewayApi.create);
const vendors = ['OPNsense', 'pfSense', 'MikroTik RouterOS', 'OpenWrt'] as const;
const success = { data: { success: true, message: 'Verified synthetic gateway connection' } };

beforeEach(() => {
  vi.clearAllMocks();
  testConnection.mockReset();
  create.mockReset();
  testConnection.mockResolvedValue(success as never);
  create.mockResolvedValue({ data: { id: 'owned-gateway' } } as never);
  useSiteStore.setState({ selectedSiteId: null });
});

async function openDialog(user: ReturnType<typeof userEvent.setup>) {
  await user.click((await screen.findAllByRole('button', { name: 'Add gateway' }))[0]);
  return within(await screen.findByRole('dialog', { name: 'Add firewall gateway' }));
}

async function fillGateway(user: ReturnType<typeof userEvent.setup>, vendor: typeof vendors[number] = 'OPNsense') {
  const dialog = await openDialog(user);
  await fillIn(user, dialog.getByLabelText('Name'), 'Owned gateway');
  await fillIn(user, dialog.getByLabelText('Host / IP'), 'gateway.example.test');
  await user.click(dialog.getAllByRole('combobox')[0]);
  await user.click(await screen.findByRole('option', { name: vendor }));
  if (vendor === 'MikroTik RouterOS' || vendor === 'OpenWrt') {
    await fillIn(user, dialog.getByLabelText('Username'), 'fixture-operator');
    await fillIn(user, dialog.getByLabelText('Password'), 'fixture-secret');
  } else if (vendor === 'pfSense') {
    // pfSense REST API v2: an API key alone (the default), no secret field.
    await fillIn(user, dialog.getByLabelText('API key'), 'fixture-key');
  } else {
    await fillIn(user, dialog.getByLabelText('API key'), 'fixture-key');
    await fillIn(user, dialog.getByLabelText('API secret'), 'fixture-secret');
  }
  return dialog;
}

describe('Firewall gateway onboarding certificate policy', () => {
  it.each(vendors)('verifies certificates by default for %s test and creation requests', async (vendor) => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user, vendor);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    await waitFor(() => expect(testConnection).toHaveBeenCalledOnce());
    expect(testConnection.mock.calls[0][0]).toMatchObject({ host: 'gateway.example.test', port: 443, verify_ssl: true });
    await user.click(dialog.getByRole('button', { name: 'Add gateway' }));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    expect(create.mock.calls[0][0]).toMatchObject({ name: 'Owned gateway', host: 'gateway.example.test', verify_ssl: true });
  });

  it.each(vendors)('requires a visible opt-out and warning for an unverified %s connection', async (vendor) => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user, vendor);
    const verify = dialog.getByRole('checkbox', { name: 'Verify SSL certificate' });
    expect(verify).toBeChecked();
    await user.click(verify);
    expect(dialog.getByRole('alert')).toHaveTextContent(/credentials.*interception/i);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    await waitFor(() => expect(testConnection).toHaveBeenCalledOnce());
    expect(testConnection.mock.calls[0][0].verify_ssl).toBe(false);
    await user.click(dialog.getByRole('button', { name: 'Add gateway' }));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    expect(create.mock.calls[0][0].verify_ssl).toBe(false);
  });

  it('clears credentials and restores the safe default after successful creation closes the dialog', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Add gateway' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    const next = await openDialog(user);
    expect(next.getByLabelText('Name')).toHaveValue('');
    expect(next.getByLabelText('Host / IP')).toHaveValue('');
    expect(next.getByRole('checkbox', { name: 'Verify SSL certificate' })).toBeChecked();
    expect(next.queryByDisplayValue('fixture-secret')).not.toBeInTheDocument();
  });

  it('does not silently weaken verification after a failed connection test', async () => {
    testConnection.mockResolvedValue({ data: { success: false, message: 'Synthetic certificate trust failure' } } as never);
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    expect(await dialog.findByText('Synthetic certificate trust failure')).toBeInTheDocument();
    await user.click(dialog.getByRole('button', { name: 'Add gateway' }));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    expect(create.mock.calls[0][0].verify_ssl).toBe(true);
  });

  it('hides a prior successful test after connection fields change', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    expect(await dialog.findByText(success.data.message)).toBeInTheDocument();
    await fillIn(user, dialog.getByLabelText('Host / IP'), '.changed');
    expect(dialog.queryByText(success.data.message)).not.toBeInTheDocument();
  });

  it('does not carry a test result into the next dialog', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    expect(await dialog.findByText(success.data.message)).toBeInTheDocument();
    await user.click(dialog.getByRole('button', { name: 'Close dialog' }));
    const next = await openDialog(user);
    expect(next.queryByText(success.data.message)).not.toBeInTheDocument();
  });

  it('ignores a late connection response after the dialog was closed and reopened', async () => {
    let resolve!: (value: never) => void;
    testConnection.mockImplementation(() => new Promise((done) => { resolve = done; }));
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    await waitFor(() => expect(testConnection).toHaveBeenCalledOnce());
    await user.click(dialog.getByRole('button', { name: 'Close dialog' }));
    const next = await fillGateway(user);
    await act(async () => { resolve(success as never); });
    await waitFor(() => expect(next.getByRole('button', { name: 'Test connection' })).toBeEnabled());
    expect(next.queryByText(success.data.message)).not.toBeInTheDocument();
  });

  it('ignores a pending response after the connection fields changed', async () => {
    let resolve!: (value: never) => void;
    testConnection.mockImplementation(() => new Promise((done) => { resolve = done; }));
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    await waitFor(() => expect(testConnection).toHaveBeenCalledOnce());
    await fillIn(user, dialog.getByLabelText('Host / IP'), '.changed');
    await act(async () => { resolve(success as never); });
    await waitFor(() => expect(dialog.getByRole('button', { name: 'Test connection' })).toBeEnabled());
    expect(dialog.queryByText(success.data.message)).not.toBeInTheDocument();
  });

  it('requires another test after changing certificate verification policy', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    expect(await dialog.findByText(success.data.message)).toBeInTheDocument();
    await user.click(dialog.getByRole('checkbox', { name: 'Verify SSL certificate' }));
    expect(dialog.queryByText(success.data.message)).not.toBeInTheDocument();
    expect(dialog.getByRole('alert')).toHaveTextContent(/credentials.*interception/i);
  });

  it('reports a rejected test request without retaining success or weakening TLS', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    expect(await dialog.findByText(success.data.message)).toBeInTheDocument();
    testConnection.mockRejectedValueOnce(new Error('Synthetic test transport failure'));
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    expect(await screen.findByText('Synthetic test transport failure')).toBeInTheDocument();
    await waitFor(() => expect(dialog.getByRole('button', { name: 'Test connection' })).toBeEnabled());
    expect(dialog.queryByText(success.data.message)).not.toBeInTheDocument();
    expect(dialog.getByRole('checkbox', { name: 'Verify SSL certificate' })).toBeChecked();
  });

  it('does not contact or create a gateway when the user cancels an untested form', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Close dialog' }));
    expect(create).not.toHaveBeenCalled();
    expect(testConnection).not.toHaveBeenCalled();
  });

  it('preserves submitted gateway identity and credentials through explicit creation', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user);
    await user.click(dialog.getByRole('button', { name: 'Add gateway' }));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    expect(create.mock.calls[0][0]).toMatchObject({ name: 'Owned gateway', host: 'gateway.example.test', vendor: 'opnsense', api_key: 'fixture-key', api_secret: 'fixture-secret' });
  });
});

describe('pfSense gateway credentials (REST API v2)', () => {
  it('offers an API key with no secret field and sends the key alone', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user, 'pfSense');
    expect(dialog.getByRole('radio', { name: 'API key' })).toHaveAttribute('aria-checked', 'true');
    expect(dialog.queryByLabelText('API secret')).not.toBeInTheDocument();
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    await waitFor(() => expect(testConnection).toHaveBeenCalledOnce());
    await user.click(dialog.getByRole('button', { name: 'Add gateway' }));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    for (const sent of [testConnection.mock.calls[0][0], create.mock.calls[0][0]]) {
      expect(sent).toMatchObject({ vendor: 'pfsense', api_key: 'fixture-key' });
      expect(sent).not.toHaveProperty('api_secret');
      expect(sent).not.toHaveProperty('username');
      expect(sent).not.toHaveProperty('password');
    }
  });

  it('switches to a local user and never sends the key typed before', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user, 'pfSense');
    await user.click(dialog.getByRole('radio', { name: 'Username and password' }));
    expect(dialog.queryByLabelText('API key')).not.toBeInTheDocument();
    await fillIn(user, dialog.getByLabelText('Username'), 'fixture-operator');
    await fillIn(user, dialog.getByLabelText('Password'), 'fixture-password');
    await user.click(dialog.getByRole('button', { name: 'Add gateway' }));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    const sent = create.mock.calls[0][0];
    expect(sent).toMatchObject({ vendor: 'pfsense', username: 'fixture-operator', password: 'fixture-password' });
    expect(sent).not.toHaveProperty('api_key');
    expect(sent).not.toHaveProperty('api_secret');
  });

  it('does not send credentials typed for another vendor', async () => {
    const user = userEvent.setup();
    renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
    const dialog = await fillGateway(user, 'OPNsense');
    await user.click(dialog.getAllByRole('combobox')[0]);
    await user.click(await screen.findByRole('option', { name: 'pfSense' }));
    await user.click(dialog.getByRole('button', { name: 'Add gateway' }));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    const sent = create.mock.calls[0][0];
    expect(sent).toMatchObject({ vendor: 'pfsense', api_key: 'fixture-key' });
    expect(sent).not.toHaveProperty('api_secret');
  });
});
