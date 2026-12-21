// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Editing a pfSense gateway offers its two credential sets (a REST API v2 key
 * alone, or a local user) and sends only the chosen one, never a secret.
 * OPNsense keeps its key and secret. API responses are doubles; nothing
 * reaches a device.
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

describe('FirewallPage edit gateway credentials', () => {
  it('replaces a pfSense key with a local user and sends no key or secret', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'pfsense');
    expect(dialog.getByRole('radio', { name: 'API key' })).toHaveAttribute('aria-checked', 'true');
    expect(dialog.queryByLabelText('API secret')).not.toBeInTheDocument();
    await fillIn(user, dialog.getByLabelText('API key'), 'stale-key');
    await user.click(dialog.getByRole('radio', { name: 'Username and password' }));
    await fillIn(user, dialog.getByLabelText('Username'), 'fixture-operator');
    await fillIn(user, dialog.getByLabelText('Password'), 'fixture-password');
    await user.click(dialog.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(update).toHaveBeenCalledOnce());
    const [, sent] = update.mock.calls[0];
    expect(sent).toMatchObject({ username: 'fixture-operator', password: 'fixture-password' });
    expect(sent).not.toHaveProperty('api_key');
    expect(sent).not.toHaveProperty('api_secret');
  });

  it('sends a new pfSense key alone', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'pfsense');
    await fillIn(user, dialog.getByLabelText('API key'), 'rotated-key');
    await user.click(dialog.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(update).toHaveBeenCalledOnce());
    const [, sent] = update.mock.calls[0];
    expect(sent).toEqual({ api_key: 'rotated-key' });
  });

  it('keeps the OPNsense key and secret fields', async () => {
    const user = userEvent.setup();
    const dialog = await openEdit(user, 'opnsense');
    expect(dialog.queryByRole('radiogroup')).not.toBeInTheDocument();
    await fillIn(user, dialog.getByLabelText('API secret'), 'rotated-secret');
    await user.click(dialog.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(update).toHaveBeenCalledOnce());
    const [, sent] = update.mock.calls[0];
    expect(sent).toEqual({ api_secret: 'rotated-secret' });
  });
});
