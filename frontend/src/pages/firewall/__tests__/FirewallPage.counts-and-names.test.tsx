// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The gateway list and what stands around it. The "Offline" tile was red for a gateway nobody had asked yet, which its
 * row calls "Unknown": the server counts those apart, as `never_asked`. And after "Sync now" or
 * "Test connection" the row was read again but the tiles kept the count from before. The menu of every row was called
 * "More actions", the message under a wrong address belonged to no field, and a connection test said nothing aloud.
 * API responses are doubles; nothing reaches a device.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import FirewallPage from '../FirewallPage';
import { gatewayApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const none = () => vi.fn().mockResolvedValue({ data: [] });
  return {
    ...actual,
    gatewayApi: {
      getAll: vi.fn(), getSummary: vi.fn(), create: vi.fn(), update: vi.fn(), delete: vi.fn(),
      triggerSync: vi.fn(), testConnection: vi.fn(), testExisting: vi.fn(),
    },
    firewallApi: {
      getRules: none(), getNATRules: none(), getVPNTunnels: none(),
      getVPNStats: vi.fn().mockResolvedValue({ data: {} }),
    },
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

const gw = (name: string, extra: Record<string, unknown> = {}) => ({
  id: name, name, vendor: 'opnsense', host: '192.0.2.1', port: 443, site_id: 's-1', organization_id: 'o-1', verify_ssl: true,
  has_credentials: true, sync_enabled: true, sync_interval_seconds: 300, sync_status: 'success', is_online: true,
  last_seen_at: '2026-12-20T10:00:00Z', last_sync_at: '2026-12-20T10:00:00Z', settings: {}, ...extra,
});
const NEW = { is_online: false, last_seen_at: null, last_sync_at: null, sync_status: 'never' };
const counts = (online: number, offline: number, never_asked = 0) => ({
  data: { total_gateways: online + offline + never_asked, online, offline, never_asked, sync_success: online, sync_failed: 0, sync_idle: 0, sync_never: 0, by_vendor: {} },
});
const show = (rows: unknown[], path = '/firewall/gateways') => {
  vi.mocked(gatewayApi.getAll).mockResolvedValue({ data: rows } as never);
  renderWithProviders(<FirewallPage />, { initialPath: path });
};
const tile = async () => {
  const titles = await screen.findAllByText('Offline', { selector: 'p' });
  return titles[0].closest('[data-testid="stat-card-body"]') as HTMLElement;
};
const menu = async (user: ReturnType<typeof userEvent.setup>, name: string, action: string) => {
  await user.click(await screen.findByRole('button', { name: `Actions for ${name}` }));
  await user.click(await screen.findByRole('menuitem', { name: action }));
};

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(gatewayApi.getSummary).mockResolvedValue(counts(1, 2) as never);
});

describe('the Offline tile', () => {
  it('does not count a gateway nobody has asked yet', async () => {
    vi.mocked(gatewayApi.getSummary).mockResolvedValue(counts(1, 1, 1) as never);
    show([gw('good'), gw('lost', { is_online: false }), gw('fresh', NEW)]);
    await screen.findAllByText('fresh');
    await waitFor(async () => expect(await tile()).toHaveTextContent(/^1Offline/));
    expect(await tile()).toHaveTextContent('1 not asked yet');
  });

  it('counts every gateway that was reached before', async () => {
    show([gw('good'), gw('lost', { is_online: false }), gw('gone', { is_online: false })]);
    await screen.findAllByText('gone');
    await waitFor(async () => expect(await tile()).toHaveTextContent(/^2Offline/));
    expect(await tile()).not.toHaveTextContent('not asked');
  });
});

it.each([
  ['Sync now', () => vi.mocked(gatewayApi.triggerSync).mockResolvedValue({ data: { status: 'success' } } as never)],
  ['Sync now', () => vi.mocked(gatewayApi.triggerSync).mockResolvedValue({ data: { status: 'failed' } } as never)],
  ['Test connection', () => vi.mocked(gatewayApi.testExisting).mockResolvedValue({ data: { success: false, message: 'No answer' } } as never)],
])('after "%s" the counts are read again, as the row is', async (action, answer) => {
  const user = userEvent.setup();
  answer();
  show([gw('good')]);
  await waitFor(() => expect(gatewayApi.getSummary).toHaveBeenCalledTimes(1));
  await menu(user, 'good', action);
  await waitFor(() => expect(gatewayApi.getAll).toHaveBeenCalledTimes(2));
  await waitFor(() => expect(gatewayApi.getSummary).toHaveBeenCalledTimes(2));
});

describe('the edit dialog', () => {
  it('ties what is wrong to its field', async () => {
    const user = userEvent.setup();
    show([gw('good')]);
    await menu(user, 'good', 'Edit gateway');
    const dialog = within(await screen.findByRole('dialog'));
    const host = dialog.getByLabelText('Host / IP');
    const port = dialog.getByLabelText('Port');
    expect(host).not.toHaveAccessibleDescription();
    await user.clear(host);
    await user.type(host, 'a b');
    await user.clear(port);
    await user.type(port, 'abc');
    expect(host).toHaveAccessibleDescription(/Invalid host/);
    expect(port).toHaveAccessibleDescription(/between 1 and 65535/);
  });

  it('announces the answer of a connection test', async () => {
    const user = userEvent.setup();
    vi.mocked(gatewayApi.testExisting).mockResolvedValue({ data: { success: false, message: 'No answer from the box' } } as never);
    show([gw('good')]);
    await menu(user, 'good', 'Edit gateway');
    const dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByRole('status')).toBeEmptyDOMElement();
    await user.click(dialog.getByRole('button', { name: 'Test connection' }));
    await waitFor(() => expect(dialog.getByRole('status')).toHaveTextContent('No answer from the box'));
  });
});
