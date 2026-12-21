// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The OpenVPN instance dialog sends what OPNsense's and pfSense's instances need.
 *
 * On the lab OPNsense 26.7 a server instance is refused without a tunnel network and
 * a certificate signed by a CA in the trust store (its own web GUI certificate has no
 * CA and is refused); a client needs its server's address. pfSense 2.8.1 needs the same
 * (a certificate with its CA on the box). The dialog asks for those on OPNsense and
 * pfSense only, and offers only the certificates they would accept.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { OpenVPNInstanceFormDialog } from '../GatewayResourceDialogs';
import { openVpnCertificateOptions } from '../gatewayWriteFields';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({
  createOpenVPNInstance: vi.fn(),
  getCertificates: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
const WEB_GUI = { uuid: 'c-0', descr: 'Web GUI', refid: '6b136d4cdfb1c', caref: '' };
const VPN_CERT = { uuid: 'c-1', descr: 'vpn server', refid: 'aa11bb22cc33d', caref: 'ca000000000001' };
const OTHER_CERT = { uuid: 'c-2', descr: 'second server', refid: 'ee44ff55aa66b', caref: 'ca000000000001' };

function certificates(rows: unknown[]) {
  api.getCertificates.mockResolvedValue({ data: { certificates: rows, count: rows.length } });
}

beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset());
  api.createOpenVPNInstance.mockResolvedValue({ data: {} });
  certificates([WEB_GUI, VPN_CERT]);
  close.mockReset();
});

/** The body as JSON puts it on the wire (undefined fields are not sent). */
const wire = (body: unknown) => JSON.parse(JSON.stringify(body));

async function sent() {
  fireEvent.click(screen.getByRole('button', { name: 'Create' }));
  await waitFor(() => expect(api.createOpenVPNInstance).toHaveBeenCalledTimes(1));
  return api.createOpenVPNInstance.mock.calls[0];
}

it('offers only certificates signed by a CA in the trust store', () => {
  expect(openVpnCertificateOptions([WEB_GUI, VPN_CERT, { refid: '', caref: 'x' }, null, 'x'])).toEqual([
    { value: 'aa11bb22cc33d', label: 'vpn server' },
  ]);
  expect(openVpnCertificateOptions(undefined)).toEqual([]);
});

it('sends an OPNsense server its tunnel network and the only usable certificate', async () => {
  renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  fireEvent.change(screen.getByRole('textbox', { name: 'Description' }), { target: { value: ' office ' } });
  await waitFor(() => expect(api.getCertificates).toHaveBeenCalledWith(GW));
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
  fireEvent.change(screen.getByRole('textbox', { name: 'Tunnel network' }), { target: { value: '10.8.0.0/24' } });
  const [gw, body] = await sent();
  expect(gw).toBe(GW);
  expect(wire(body)).toEqual({
    description: 'office', role: 'server', protocol: 'udp', port: 1194, enabled: true,
    tunnel_network: '10.8.0.0/24', certificate: 'aa11bb22cc33d',
  });
});

it('makes the operator choose among several certificates', async () => {
  const user = userEvent.setup();
  certificates([VPN_CERT, OTHER_CERT]);
  renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  fireEvent.change(screen.getByRole('textbox', { name: 'Description' }), { target: { value: 'office' } });
  fireEvent.change(screen.getByRole('textbox', { name: 'Tunnel network' }), { target: { value: '10.8.0.0/24' } });
  expect(await screen.findByText('Choose a certificate')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
  await user.click(screen.getByRole('combobox', { name: 'Certificate' }));
  await user.click(await screen.findByRole('option', { name: 'second server' }));
  const [, body] = await sent();
  expect(body.certificate).toBe('ee44ff55aa66b');
});

it('says so when the firewall has no certificate OPNsense would accept', async () => {
  certificates([WEB_GUI]);
  renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  fireEvent.change(screen.getByRole('textbox', { name: 'Description' }), { target: { value: 'office' } });
  fireEvent.change(screen.getByRole('textbox', { name: 'Tunnel network' }), { target: { value: '10.8.0.0/24' } });
  expect(await screen.findByText(/no certificate signed by a certificate authority/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
});

it('does not call a failed certificate read an empty trust store', async () => {
  api.getCertificates.mockRejectedValue(new Error('boom'));
  renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  expect(await screen.findByText(/Could not read the firewall's certificates/)).toBeInTheDocument();
  expect(screen.queryByText(/no certificate signed by a certificate authority/)).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
});

it('sends an OPNsense client its server address instead of a tunnel network', async () => {
  const user = userEvent.setup();
  renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  fireEvent.change(screen.getByRole('textbox', { name: 'Description' }), { target: { value: 'to hq' } });
  await user.click(screen.getByRole('combobox', { name: 'Role' }));
  await user.click(await screen.findByRole('option', { name: 'Client' }));
  expect(screen.queryByRole('textbox', { name: 'Tunnel network' })).not.toBeInTheDocument();
  await waitFor(() => expect(api.getCertificates).toHaveBeenCalled());
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
  fireEvent.change(screen.getByRole('textbox', { name: 'Server address' }), { target: { value: ' vpn.example.com ' } });
  const [, body] = await sent();
  expect(body).toMatchObject({ role: 'client', remote: 'vpn.example.com', certificate: 'aa11bb22cc33d' });
  expect(wire(body)).not.toHaveProperty('tunnel_network');
});

it('sends a pfSense server its tunnel network and certificate too', async () => {
  renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="pfsense" />);
  fireEvent.change(screen.getByRole('textbox', { name: 'Description' }), { target: { value: 'office' } });
  await waitFor(() => expect(api.getCertificates).toHaveBeenCalledWith(GW));
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
  fireEvent.change(screen.getByRole('textbox', { name: 'Tunnel network' }), { target: { value: '10.8.0.0/24' } });
  const [, body] = await sent();
  expect(wire(body)).toEqual({
    description: 'office', role: 'server', protocol: 'udp', port: 1194, enabled: true,
    tunnel_network: '10.8.0.0/24', certificate: 'aa11bb22cc33d',
  });
});

it('says where pfSense makes a certificate when it has none', async () => {
  certificates([WEB_GUI]);
  renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="pfsense" />);
  expect(await screen.findByText(/System > Certificates in pfSense/)).toBeInTheDocument();
});

it('keeps the plain form for other vendors', async () => {
  renderWithProviders(<OpenVPNInstanceFormDialog open onOpenChange={close} gatewayId={GW} vendor="openwrt" />);
  fireEvent.change(screen.getByRole('textbox', { name: 'Description' }), { target: { value: 'office' } });
  expect(screen.queryByRole('textbox', { name: 'Tunnel network' })).not.toBeInTheDocument();
  expect(screen.queryByRole('combobox', { name: 'Certificate' })).not.toBeInTheDocument();
  const [, body] = await sent();
  expect(api.getCertificates).not.toHaveBeenCalled();
  expect(wire(body)).toEqual({ description: 'office', role: 'server', protocol: 'udp', port: 1194, enabled: true });
});
