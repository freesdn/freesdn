// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The gateway write dialogs send the API's field names.
 *
 * The Push rule dialog once sent `source` / `destination` / `destination_port`; the API
 * dropped them and created the rule for any source, any destination and any port. The
 * DNS, DHCP and port-forward dialogs sent names the API refused (422). Addresses are
 * documentation ranges.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import {
  DHCPStaticMappingFormDialog,
  DNSDomainOverrideFormDialog,
  DNSOverrideFormDialog,
  FirewallRuleFormDialog,
  PortForwardFormDialog,
  WireGuardPeerFormDialog,
} from '../GatewayResourceDialogs';
import { renderWithProviders } from '@/test-utils';

const api = vi.hoisted(() => ({
  pushRule: vi.fn(),
  createDNSOverride: vi.fn(),
  updateDNSDomainOverride: vi.fn(),
  createDHCPStaticMapping: vi.fn(),
  createPortForward: vi.fn(),
  createWireGuardPeer: vi.fn(),
}));
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, gatewayApi: api };
});

const GW = '12345678-1234-4123-8123-123456789abc';
const close = vi.fn();
beforeEach(() => {
  Object.values(api).forEach((fn) => fn.mockReset().mockResolvedValue({ data: {} }));
  close.mockReset();
});

function fill(values: Record<number, string>) {
  const boxes = screen.getAllByRole('textbox');
  Object.entries(values).forEach(([i, value]) => fireEvent.change(boxes[Number(i)], { target: { value } }));
}

async function sent(fn: ReturnType<typeof vi.fn>, button: string) {
  fireEvent.click(screen.getByRole('button', { name: button }));
  await waitFor(() => expect(fn).toHaveBeenCalledTimes(1));
  return fn.mock.calls[0];
}

it('pushes a rule with the source, destination and port the operator typed', async () => {
  renderWithProviders(<FirewallRuleFormDialog open onOpenChange={close} gatewayId={GW} />);
  fill({ 0: '192.0.2.10', 2: '198.51.100.20', 3: '443' });
  const [gw, body] = await sent(api.pushRule, 'Push Rule');
  expect(gw).toBe(GW);
  expect(body).toMatchObject({ source_address: '192.0.2.10', dest_address: '198.51.100.20', dest_port: '443' });
  expect(body).not.toHaveProperty('source');
  expect(body).not.toHaveProperty('destination');
  expect(body).not.toHaveProperty('destination_port');
});

it('creates a DNS host override with hostname and server', async () => {
  renderWithProviders(<DNSOverrideFormDialog open onOpenChange={close} gatewayId={GW} />);
  fill({ 0: 'nas', 1: 'lab.invalid', 2: '192.0.2.30' });
  const [, body] = await sent(api.createDNSOverride, 'Create');
  expect(body).toMatchObject({ hostname: 'nas', domain: 'lab.invalid', server: '192.0.2.30' });
  expect(body).not.toHaveProperty('host');
  expect(body).not.toHaveProperty('ip');
});

it('edits a pfSense host override whose ip is a list', async () => {
  renderWithProviders(
    <DNSOverrideFormDialog open onOpenChange={close} gatewayId={GW} item={{ id: '0', host: 'nas', domain: 'lab.invalid', ip: ['192.0.2.30'] }} />,
  );
  expect(screen.getAllByRole('textbox').map((b) => (b as HTMLInputElement).value).slice(0, 3)).toEqual(['nas', 'lab.invalid', '192.0.2.30']);
});

it('folds a domain override port into the server as server@port, and reads it back', async () => {
  renderWithProviders(
    <DNSDomainOverrideFormDialog open onOpenChange={close} gatewayId={GW} item={{ uuid: 'u1', domain: 'corp.invalid', server: '192.0.2.53@5353' }} />,
  );
  const [, uuid, body] = await sent(api.updateDNSDomainOverride, 'Update');
  expect(uuid).toBe('u1');
  expect(body).toEqual({ domain: 'corp.invalid', server: '192.0.2.53@5353', description: '', enabled: true });
});

it('creates a DHCP static mapping with mac_address, ip_address and interface', async () => {
  renderWithProviders(<DHCPStaticMappingFormDialog open onOpenChange={close} gatewayId={GW} />);
  fill({ 0: '02:00:00:00:00:01', 1: '192.0.2.40' });
  const [, body] = await sent(api.createDHCPStaticMapping, 'Create');
  expect(body).toMatchObject({ mac_address: '02:00:00:00:00:01', ip_address: '192.0.2.40', interface: 'lan' });
  expect(body).not.toHaveProperty('mac');
  expect(body).not.toHaveProperty('ipaddr');
});

it('creates a port forward with destination_port and source_net', async () => {
  renderWithProviders(<PortForwardFormDialog open onOpenChange={close} gatewayId={GW} />);
  const typed = { '8080': '8443', '192.168.1.150': '192.0.2.50', '80': '443' };
  Object.entries(typed).forEach(([placeholder, value]) => fireEvent.change(screen.getByPlaceholderText(placeholder), { target: { value } }));
  const [, body] = await sent(api.createPortForward, 'Create');
  expect(body).toMatchObject({ destination_port: '8443', target_ip: '192.0.2.50', target_port: '443' });
  expect(Object.keys(body).sort()).toEqual(
    ['description', 'destination_port', 'enabled', 'interface', 'protocol', 'source_net', 'source_port', 'target_ip', 'target_port'],
  );
});

it('splits a WireGuard endpoint into address and port', async () => {
  renderWithProviders(<WireGuardPeerFormDialog open onOpenChange={close} gatewayId={GW} />);
  const inputs = screen.getAllByRole('textbox') as HTMLInputElement[];
  fireEvent.change(inputs[0], { target: { value: 'laptop' } });
  fireEvent.change(inputs[1], { target: { value: 'cHVibGljLWtleQ==' } });
  fireEvent.change(inputs[2], { target: { value: '10.10.10.2/32' } });
  fireEvent.change(inputs[3], { target: { value: 'vpn.example.org:51820' } });
  const [, body] = await sent(api.createWireGuardPeer, 'Create');
  expect(body).toMatchObject({ tunnel_address: '10.10.10.2/32', endpoint_address: 'vpn.example.org', endpoint_port: 51820 });
  expect(body).not.toHaveProperty('allowed_ips');
  expect(body).not.toHaveProperty('endpoint');
});
