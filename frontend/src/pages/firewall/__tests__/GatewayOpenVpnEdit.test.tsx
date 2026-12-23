// SPDX-License-Identifier: AGPL-3.0-only
/**
 * OPNsense and pfSense OpenVPN instances can be changed, not only created and deleted. The edit opens on the row as
 * the VPN tab lists it, sends only what changed, keeps the instance's certificate unless one is picked, and never
 * turns a server into a client. Addresses are documentation ranges.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { OpenVPNInstanceFormDialog } from '../GatewayResourceDialogs';
import { openVpnChanges, openVpnFormFromRow } from '../gateway-tabs/gatewayRowForms';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({
  createOpenVPNInstance: vi.fn(),
  updateOpenVPNInstance: vi.fn(),
  getCertificates: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: {} }));
  api.getCertificates.mockResolvedValue({ data: { certificates: [{ refid: '64f1a0c2b9e3d', descr: 'vpn.example.com', caref: '64f1a0c2b9e3a' }] } });
  close.mockReset();
});

// OPNsense's search_instance row and pfSense's (gateway_reads.openvpn_instances): its interface name is the id.
const opnServer = { uuid: '6f1c2a90-3b4d-4e5f-8a6b-7c8d9e0f1a21', role: 'server', description: 'Remote access', enabled: '1', proto: 'udp', port: '1194', server: '10.10.200.0/24' };
const pfServer = { id: 'ovpns1', vpnid: 1, role: 'server', description: 'Branch remote access', enabled: true, proto: 'UDP4', port: '1194', tunnel_network: '10.252.0.0/24' };
const pfClient = { id: 'ovpnc2', vpnid: 2, role: 'client', description: 'To HQ', enabled: false, proto: 'TCP', port: '1195', remote: '198.51.100.20' };

describe('instance form', () => {
  it('reads either vendor and sends only what changed', () => {
    const opn = openVpnFormFromRow(opnServer);
    expect(opn).toMatchObject({ role: 'server', protocol: 'udp', port: 1194, tunnel_network: '10.10.200.0/24', enabled: true, certificate: '' });
    expect(openVpnChanges(opn, opn)).toBeNull();
    const pf = openVpnFormFromRow(pfClient);
    expect(pf).toMatchObject({ role: 'client', protocol: 'tcp', port: 1195, remote: '198.51.100.20', enabled: false });
    expect(openVpnChanges(pf, { ...pf, enabled: true, tunnel_network: '10.9.0.0/24' })).toEqual({ enabled: true });
    expect(openVpnChanges(pf, { ...pf, role: 'server' })).toBeNull();
  });
});

describe('edit dialog', () => {
  it("changes a pfSense server's port by its interface name, keeping its certificate", async () => {
    renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="pfsense" item={pfServer} />);
    expect(screen.getByText('Edit OpenVPN instance')).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Role' })).toBeDisabled();
    const update = screen.getByRole('button', { name: 'Update' });
    expect(update).toBeDisabled();
    fireEvent.change(screen.getByRole('spinbutton', { name: 'Port' }), { target: { value: '1196' } });
    fireEvent.click(update);
    await waitFor(() => expect(api.updateOpenVPNInstance).toHaveBeenCalledTimes(1));
    expect(api.updateOpenVPNInstance).toHaveBeenCalledWith(GW, 'ovpns1', { port: 1196 }, false);
    expect(api.createOpenVPNInstance).not.toHaveBeenCalled();
  });

  it("turns off an OPNsense server and refuses an emptied tunnel", async () => {
    renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" item={opnServer} />);
    const tunnel = screen.getByRole('textbox', { name: 'Tunnel network' });
    expect(tunnel).toHaveValue('10.10.200.0/24');
    fireEvent.click(screen.getByRole('switch'));
    fireEvent.change(tunnel, { target: { value: '' } });
    expect(screen.getByRole('button', { name: 'Update' })).toBeDisabled();
    fireEvent.change(tunnel, { target: { value: '10.10.200.0/24' } });
    fireEvent.click(screen.getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(api.updateOpenVPNInstance).toHaveBeenCalledTimes(1));
    expect(api.updateOpenVPNInstance).toHaveBeenCalledWith(GW, opnServer.uuid, { enabled: false }, false);
  });
});
