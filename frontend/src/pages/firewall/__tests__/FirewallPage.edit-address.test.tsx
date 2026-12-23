// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Until 2026-12-08 the edit-gateway dialog checked neither host nor port: a host with a space saved, and a port of
 * "abc" was sent as no port at all. Add and edit now share one check (gatewayAddress.ts) and say what is wrong.
 * API responses are doubles; nothing reaches a device.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import FirewallPage from '../FirewallPage';
import { gatewayApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

// Whole pages and dialogs are filled in: more than the default 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    gatewayApi: {
      getAll: vi.fn(),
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

const getAll = vi.mocked(gatewayApi.getAll);
const update = vi.mocked(gatewayApi.update);

function gateway(vendor: string) {
  return {
    id: `gw-${vendor}`,
    org_id: 'org-1',
    name: `Edge ${vendor}`,
    vendor,
    host: 'edge.example.test',
    port: 443,
    verify_ssl: true,
    has_credentials: true,
    sync_enabled: true,
    sync_interval_seconds: 900,
    sync_status: 'success',
    is_online: true,
   
    settings: {},
    created_at: '2026-11-01T00:00:00Z',
    updated_at: '2026-11-01T00:00:00Z',
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  update.mockResolvedValue({ data: {} } as never);
});

async function openEdit(user: ReturnType<typeof userEvent.setup>, vendor: string) {
  getAll.mockResolvedValue({ data: [gateway(vendor)] } as never);
  renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
  const cell = (await screen.findAllByText(`Edge ${vendor}`)).find((el) => el.closest('tr'));
  const row = cell!.closest('tr') as HTMLElement;
  const trigger = within(row)
    .getAllByRole('button')
    .find((b) => b.getAttribute('aria-haspopup') === 'menu');
  await user.click(trigger!);
  await user.click(await screen.findByRole('menuitem', { name: 'Edit gateway' }));
  return within(await screen.findByRole('dialog'));
}

describe('FirewallPage edit gateway address', () => {
  it('refuses a port that is not 1 to 65535 and says so', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'opnsense');
    const port = dialog.getByLabelText('Port');
    await user.clear(port);
    await user.type(port, 'abc');
    expect(dialog.getByText('Port must be between 1 and 65535')).toBeInTheDocument();
    expect(dialog.getByRole('button', { name: /Save changes/ })).toBeDisabled();
    await user.clear(port);
    await user.type(port, '8443');
    expect(dialog.queryByText('Port must be between 1 and 65535')).not.toBeInTheDocument();
    // A new port is a move: it needs the API secret again (S4).
    await user.type(dialog.getByLabelText('API secret'), 'synthetic-secret');
    await user.click(dialog.getByRole('button', { name: /Save changes/ }));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1]).toMatchObject({ port: 8443 });
  });

  // The device clients bracket an IPv6 host in their URLs since 41207d39d, so the forms take a bare IPv6 address.
  it('takes a bare IPv6 host and sends it trimmed', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'opnsense');
    const host = dialog.getByLabelText(/Host/);
    // user-event reads '[' as a key name; '[[' types one bracket.
    for (const bad of ['[[2001:db8::1]', 'fe80::1%eth0', '2001:db8::zz']) {
      await user.clear(host);
      await user.type(host, bad);
      expect(dialog.getByText(/^Invalid host/)).toBeInTheDocument();
    }
    await user.clear(host);
    await user.type(host, ' 2001:db8::1 ');
    expect(dialog.queryByText(/^Invalid host/)).not.toBeInTheDocument();
    await user.type(dialog.getByLabelText('API secret'), 'synthetic-secret');
    await user.click(dialog.getByRole('button', { name: /Save changes/ }));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1]).toMatchObject({ host: '2001:db8::1' });
  });

  it('refuses a host with a space', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'opnsense');
    const host = dialog.getByLabelText(/Host/);
    await user.clear(host);
    await user.type(host, 'edge example.test');
    expect(dialog.getByText(/^Invalid host/)).toBeInTheDocument();
    expect(dialog.getByRole('button', { name: /Save changes/ })).toBeDisabled();
  });
});

describe('FirewallPage edit gateway: a move needs the secret again (S4)', () => {
  it('holds Save on a new host until the API secret is typed, and says why', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'opnsense');
    expect(dialog.queryByText(/A new address needs the API secret again/)).toBeNull();
    const host = dialog.getByLabelText(/Host/);
    await user.clear(host);
    await user.type(host, 'edge2.example.test');
    expect(dialog.getByText(/A new address needs the API secret again/)).toBeInTheDocument();
    expect(dialog.getByRole('button', { name: /Save changes/ })).toBeDisabled();
    await user.type(dialog.getByLabelText('API secret'), 'synthetic-secret');
    await user.click(dialog.getByRole('button', { name: /Save changes/ }));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update.mock.calls[0][1]).toMatchObject({ host: 'edge2.example.test', api_secret: 'synthetic-secret' });
  });

  it('asks a MikroTik move for the password, and a host differing only in case is no move', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'mikrotik');
    const host = dialog.getByLabelText(/Host/);
    await user.clear(host);
    await user.type(host, 'EDGE.example.test');
    expect(dialog.queryByText(/A new address needs/)).toBeNull();
    await user.clear(host);
    await user.type(host, '192.0.2.1');
    expect(dialog.getByText(/A new address needs the password again/)).toBeInTheDocument();
    expect(dialog.getByRole('button', { name: /Save changes/ })).toBeDisabled();
  });
});
