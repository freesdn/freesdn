// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Connect and Disconnect on an IPsec tunnel read the tunnels again but not the live status under them, which nothing
 * else refreshes: "1 active SA" and the established association stayed on the page after the tunnel was taken down.
 * The message said "Tunnel connected" while the gateway had only been told to connect it ("IPsec tunnel connecting").
 * Under it stood the server's English sentence for the same, in every language; only a note it adds belongs there.
 * API responses are doubles; nothing reaches a device.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';

const ID = '12345678-1234-4123-8123-123456789abc';
const TUNNEL = '22345678-1234-4123-8123-123456789abc';
const PEER = '32345678-1234-4123-8123-123456789abc';
const api = vi.hoisted(() => ({
  ipsec: vi.fn(), status: vi.fn(), connect: vi.fn(), disconnect: vi.fn(), toast: vi.fn(),
  wireguard: vi.fn(), handshakes: vi.fn(), deletePeer: vi.fn(),
}));

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: api.toast }) }));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const empty = vi.fn().mockResolvedValue({ data: {} });
  const methods = {
    getById: vi.fn(async (id: string) => ({ data: {
      id, name: 'Edge one', vendor: 'opnsense', host: 'gateway.example.test', port: 443, is_online: true, settings: {},
      sync_enabled: true, sync_status: 'success', sync_interval_seconds: 300,
      created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
    } })),
    getIPsec: api.ipsec, getIPsecStatus: api.status, connectIPsecTunnel: api.connect, disconnectIPsecTunnel: api.disconnect,
    getWireGuard: api.wireguard, getWireGuardHandshakes: api.handshakes, deleteWireGuardPeer: api.deletePeer,
  };
  return {
    ...actual,
    gatewayApi: new Proxy(methods, { get: (target, name) => (name in target ? target[name as keyof typeof target] : empty) }),
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});

const tunnel = (connected: boolean) => ({ data: { phase1: [{ uuid: TUNNEL, description: 'to-hq', remote_gateway: '198.51.100.20', connected }], phase2: [] } });
const live = (sas: number) => ({ data: { vendor: 'opnsense', status: { sad: Array.from({ length: sas }, (_, i) => ({ src: '192.0.2.1', dst: '198.51.100.20', spi: `c0${i}` })), spd: [] } } });

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset());
  api.wireguard.mockResolvedValue({ data: { servers: [], peers: [{ uuid: PEER, name: 'phone', public_key: 'cGVlci1rZXk=' }] } });
  api.handshakes.mockResolvedValue({ data: { handshakes: [{ peer: 'phone', latest_handshake: null, status: 'offline' }] } });
  api.ipsec.mockResolvedValue(tunnel(true));
  api.status.mockResolvedValue(live(1));
});
const open = () => renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/vpn`, routePath: '/firewall/gateways/:id/:tab' });

it.each([
  ['Disconnect', true, 'disconnect', 'IPsec tunnel disconnecting', undefined, 'Disconnecting the tunnel', '0 active SAs'],
  ['Connect', false, 'connect', 'IPsec tunnel connecting; the peer has not answered yet', 'IPsec tunnel connecting; the peer has not answered yet', 'Connecting the tunnel', '1 active SA'],
] as const)('%s reads the live status again and does not say it is done', async (action, before, method, message, description, title, badge) => {
  api.ipsec.mockResolvedValueOnce(tunnel(before)).mockResolvedValue(tunnel(!before));
  api.status.mockResolvedValueOnce(live(before ? 1 : 0)).mockResolvedValue(live(before ? 0 : 1));
  api[method].mockResolvedValue({ data: { success: true, message } });
  open();
  fireEvent.click(await screen.findByRole('button', { name: `${action}: to-hq` }, { timeout: 8000 }));
  await waitFor(() => expect(api.toast).toHaveBeenCalledWith({ title, description }));
  expect(await screen.findByText(badge)).toBeInTheDocument();
}, 20_000);

it('a deleted WireGuard peer leaves the handshakes too', async () => {
  api.deletePeer.mockResolvedValue({ data: { success: true, message: 'ok' } });
  open();
  fireEvent.click(await screen.findByRole('button', { name: 'Delete phone' }, { timeout: 8000 }));
  await waitFor(() => expect(screen.getAllByText('phone', { selector: 'td *, td' }).length).toBeGreaterThan(1));
  api.wireguard.mockResolvedValue({ data: { servers: [], peers: [] } });
  api.handshakes.mockResolvedValue({ data: { handshakes: [] } });
  fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Delete' }));
  await waitFor(() => expect(api.deletePeer).toHaveBeenCalled());
  await waitFor(() => expect(screen.queryByText('phone')).toBeNull());
}, 20_000);
