// SPDX-License-Identifier: AGPL-3.0-only
/**
 * WireGuard servers and peers can be changed on OPNsense and pfSense. The edit opens on the row as the gateway lists
 * it (OPNsense names a peer's endpoint server_address / server_port and lists the peer under its server's `peers`;
 * pfSense names the tunnel and sends address lists) and sends the name, which the API requires, plus what changed.
 * Keys are placeholders, addresses documentation ranges.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { WireGuardPeerFormDialog, WireGuardServerFormDialog } from '../GatewayResourceDialogs';
import {
  wireGuardPeerChanges, wireGuardPeerFormFromRow, wireGuardServerChanges, wireGuardServerFormFromRow,
} from '../gateway-tabs/gatewayRowForms';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({
  getWireGuard: vi.fn(),
  createWireGuardServer: vi.fn(),
  updateWireGuardServer: vi.fn(),
  createWireGuardPeer: vi.fn(),
  updateWireGuardPeer: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const opnServer = { uuid: 'opn-wg-srv-0001', name: 'wg-hq', enabled: true, listen_port: 51820, tunnel_address: '10.250.0.1/24', peers: ['opn-wg-peer-0001'] };
const opnPeer = { uuid: 'opn-wg-peer-0001', name: 'branch-02', enabled: true, public_key: 'placeholder-key=', server_address: '198.51.100.20', server_port: 51820, tunnel_address: '10.250.0.2/32', endpoint_address: '', keepalive: 25 };
const pfServer = { id: 'tun_wg0', name: 'To HQ', enabled: true, listen_port: 51820, tunnel_address: ['10.250.0.2/24'] };
const pfPeer = { id: 'pfref.abc', name: 'hq-edge', enabled: true, tunnel: 'tun_wg0', public_key: '', endpoint_address: '203.0.113.10', endpoint_port: 51820, tunnel_address: ['10.250.0.1/32', '10.10.0.0/16'], keepalive: 25 };

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: {} }));
  api.getWireGuard.mockResolvedValue({ data: { servers: [opnServer], peers: [opnPeer] } });
});

describe('row forms', () => {
  it('reads OPNsense and pfSense servers', () => {
    expect(wireGuardServerFormFromRow(opnServer)).toEqual({ name: 'wg-hq', listen_port: 51820, tunnel: '10.250.0.1/24', enabled: true });
    expect(wireGuardServerFormFromRow(pfServer).tunnel).toBe('10.250.0.2/24');
  });

  it("finds an OPNsense peer's server and endpoint, and a pfSense peer's tunnel", () => {
    expect(wireGuardPeerFormFromRow(opnPeer, [opnServer])).toMatchObject({ server: 'opn-wg-srv-0001', endpoint: '198.51.100.20:51820', allowed: '10.250.0.2/32' });
    expect(wireGuardPeerFormFromRow(pfPeer, [pfServer])).toMatchObject({ server: 'tun_wg0', endpoint: '203.0.113.10:51820', allowed: '10.250.0.1/32, 10.10.0.0/16' });
  });

  it('sends the name and only what changed', () => {
    const s = wireGuardServerFormFromRow(opnServer);
    expect(wireGuardServerChanges(s, s)).toBeNull();
    expect(wireGuardServerChanges(s, { ...s, listen_port: 51821 })).toEqual({ name: 'wg-hq', listen_port: 51821 });
    const p = wireGuardPeerFormFromRow(pfPeer, [pfServer]);
    expect(wireGuardPeerChanges(p, p)).toBeNull();
    expect(wireGuardPeerChanges(p, { ...p, endpoint: '' })).toEqual({ name: 'hq-edge', endpoint_address: null, endpoint_port: null });
  });
});

describe('edit dialogs', () => {
  it('changes an OPNsense server by its uuid', async () => {
    renderWithProviders(<WireGuardServerFormDialog open onOpenChange={vi.fn()} gatewayId={GW} item={opnServer} />);
    expect(screen.getByText('Edit WireGuard server')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Update' })).toBeDisabled();
    fireEvent.click(screen.getByRole('switch'));
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateWireGuardServer).toHaveBeenCalledTimes(1));
    expect(api.updateWireGuardServer).toHaveBeenCalledWith(GW, 'opn-wg-srv-0001', { name: 'wg-hq', enabled: false }, false);
  });

  it('moves an OPNsense peer to a new endpoint', async () => {
    renderWithProviders(<WireGuardPeerFormDialog open onOpenChange={vi.fn()} gatewayId={GW} item={opnPeer} />);
    const endpoint = await screen.findByDisplayValue('198.51.100.20:51820');
    fireEvent.change(endpoint, { target: { value: '198.51.100.21:51820' } });
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateWireGuardPeer).toHaveBeenCalledTimes(1));
    expect(api.updateWireGuardPeer).toHaveBeenCalledWith(GW, 'opn-wg-peer-0001', { name: 'branch-02', endpoint_address: '198.51.100.21', endpoint_port: 51820 }, false);
    expect(api.createWireGuardPeer).not.toHaveBeenCalled();
  });
});
