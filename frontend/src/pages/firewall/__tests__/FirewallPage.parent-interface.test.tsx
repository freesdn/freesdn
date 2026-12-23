// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The interface new VLANs are made on can be set for a gateway. The API replaces the whole settings object and ignores
 * a name it does not accept without saying so, so the form keeps the other settings and checks the name.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import FirewallPage from '../FirewallPage';
import { gatewayApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders, fillIn } from '@/test-utils';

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

function gateway(vendor: string, settings: Record<string, unknown>) {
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
    settings,
    created_at: '2026-11-01T00:00:00Z',
    updated_at: '2026-11-01T00:00:00Z',
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  update.mockResolvedValue({ data: {} } as never);
});

async function openEdit(user: ReturnType<typeof userEvent.setup>, vendor: string, settings: Record<string, unknown> = {}) {
  getAll.mockResolvedValue({ data: [gateway(vendor, settings)] } as never);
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

const FIELD = /Parent interface for new VLANs/;

describe('FirewallPage edit gateway, parent interface', () => {
  it('sends the name with the other settings, and only when it changed', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'mikrotik', { timeout: 20 });
    await fillIn(user, dialog.getByLabelText(FIELD), 'bridge-lan');
    await user.click(dialog.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(update).toHaveBeenCalledOnce());
    expect(update.mock.calls[0][1]).toEqual({ settings: { timeout: 20, parent_interface: 'bridge-lan' } });
  });

  it('shows the stored name, and takes it out when the field is emptied', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'opnsense', { timeout: 20, parent_interface: 'igb1' });
    expect(dialog.getByLabelText(FIELD)).toHaveValue('igb1');
    await user.clear(dialog.getByLabelText(FIELD));
    await user.click(dialog.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(update).toHaveBeenCalledOnce());
    expect(update.mock.calls[0][1]).toEqual({ settings: { timeout: 20 } });
  });

  it('leaves the settings out when the name did not change', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'openwrt', { parent_interface: 'br-lan' });
    await fillIn(user, dialog.getByLabelText('Password'), 'fixture-password');
    await user.click(dialog.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(update).toHaveBeenCalledOnce());
    expect(update.mock.calls[0][1]).not.toHaveProperty('settings');
  });

  it('refuses a name the server would ignore', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'pfsense');
    await fillIn(user, dialog.getByLabelText(FIELD), 'LAN port');
    expect(dialog.getByText('Use letters, digits and . _ : - only, up to 64 characters.')).toBeInTheDocument();
    expect(dialog.getByRole('button', { name: 'Save changes' })).toBeDisabled();
  });
});
