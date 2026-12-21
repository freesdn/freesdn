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
import { QueryClient } from '@tanstack/react-query';
import {
  AliasFormDialog,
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
  updateAlias: vi.fn(),
  createDNSOverride: vi.fn(),
  updateDNSDomainOverride: vi.fn(),
  createDHCPStaticMapping: vi.fn(),
  updateDHCPStaticMapping: vi.fn(),
  createPortForward: vi.fn(),
  createWireGuardPeer: vi.fn(),
  getWireGuard: vi.fn(),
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
  const [gw, body] = await sent(api.pushRule, 'Push rule');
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

it('edits a pfSense DHCP mapping by its row reference, on its own interface', async () => {
  const item = { uuid: 'pfref.eyJtYWMiOiIwMiJ9', id: 0, mac: '02:00:00:00:00:01', ipaddr: '192.0.2.40', parent_id: 'opt1' };
  renderWithProviders(<DHCPStaticMappingFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
  const [gw, ref, body] = await sent(api.updateDHCPStaticMapping, 'Update');
  expect([gw, ref]).toEqual([GW, item.uuid]);
  expect(body).toMatchObject({ mac_address: '02:00:00:00:00:01', ip_address: '192.0.2.40', interface: 'opt1' });
});

it('edits an OPNsense alias as the type it has, not as a host alias', async () => {
  const item = { uuid: 'a-1', name: 'lab_nets', alias_type: 'network', content: ['192.0.2.0/24'] };
  renderWithProviders(<AliasFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
  const [gw, ref, body] = await sent(api.updateAlias, 'Update');
  expect([gw, ref]).toEqual([GW, 'a-1']);
  expect(body).toMatchObject({ name: 'lab_nets', alias_type: 'network', content: ['192.0.2.0/24'] });
});

it('keeps an alias type the list does not offer', async () => {
  // An OPNsense network group opened as "host", so saving it changed its type (3862fbd6d reads five more types).
  const item = { uuid: 'a-2', name: 'both_sites', alias_type: 'networkgroup', content: ['lab_nets', 'branch_nets'], enabled: '1' };
  renderWithProviders(<AliasFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
  const [, ref, body] = await sent(api.updateAlias, 'Update');
  expect(ref).toBe('a-2');
  expect(body).toMatchObject({ name: 'both_sites', alias_type: 'networkgroup', content: ['lab_nets', 'branch_nets'] });
});

it('re-reads the aliases when the firewall refuses the edit, and keeps the dialog open', async () => {
  // OPNsense 26.7 no longer recreates an alias deleted on the box: the edit is refused with a 404.
  const reread = vi.spyOn(QueryClient.prototype, 'invalidateQueries');
  api.updateAlias.mockRejectedValue(Object.assign(new Error('gone'), {
    isAxiosError: true, response: { status: 404, data: { detail: 'OPNsense holds no alias with the id a-3' } },
  }));
  const item = { uuid: 'a-3', name: 'gone_nets', alias_type: 'network', content: ['192.0.2.0/24'], enabled: '1' };
  renderWithProviders(<AliasFormDialog open onOpenChange={close} gatewayId={GW} item={item} />);
  await sent(api.updateAlias, 'Update');
  await waitFor(() => expect(reread).toHaveBeenCalledWith({ queryKey: ['gateways', GW, 'aliases'] }));
  expect(close).not.toHaveBeenCalled();
  reread.mockRestore();
});

it('edits an OpenWrt address set with the entries it has', async () => {
  // OpenWrt sends `entries` and `family`, not `content` and a type: the dialog opened such a set empty.
  const item = { id: 'cfg0a1b2c', name: 'lab_hosts', family: 'ipv4', entries: ['192.0.2.10', '192.0.2.11'], enabled: true };
  renderWithProviders(<AliasFormDialog open onOpenChange={close} gatewayId={GW} vendor="openwrt" item={item} />);
  const [gw, ref, body] = await sent(api.updateAlias, 'Update');
  expect([gw, ref]).toEqual([GW, 'cfg0a1b2c']);
  expect(body).toMatchObject({ name: 'lab_hosts', alias_type: 'host', content: ['192.0.2.10', '192.0.2.11'] });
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

function wireGuardServers(...servers: Record<string, string>[]) {
  api.getWireGuard.mockResolvedValue({ data: { servers, peers: [] } });
}

it('splits a WireGuard endpoint into address and port', async () => {
  wireGuardServers({ uuid: 'u-1', name: 'wg-office' });
  renderWithProviders(<WireGuardPeerFormDialog open onOpenChange={close} gatewayId={GW} />);
  const inputs = screen.getAllByRole('textbox') as HTMLInputElement[];
  fireEvent.change(inputs[0], { target: { value: 'laptop' } });
  fireEvent.change(inputs[1], { target: { value: 'cHVibGljLWtleQ==' } });
  fireEvent.change(inputs[2], { target: { value: '10.10.10.2/32' } });
  fireEvent.change(inputs[3], { target: { value: 'vpn.example.org:51820' } });
  // The only server is chosen for the operator (its row id, as the VPN tab uses).
  await waitFor(() => expect(screen.getByRole('button', { name: 'Create' })).not.toBeDisabled());
  const [, body] = await sent(api.createWireGuardPeer, 'Create');
  expect(body).toMatchObject({
    server: 'u-1',
    tunnel_address: '10.10.10.2/32',
    endpoint_address: 'vpn.example.org',
    endpoint_port: 51820,
  });
  expect(body).not.toHaveProperty('allowed_ips');
  expect(body).not.toHaveProperty('endpoint');
});

it('makes the operator choose among several WireGuard servers', async () => {
  wireGuardServers({ uuid: 'u-1', name: 'wg-office' }, { id: 'id-2', name: 'wg-lab' });
  renderWithProviders(<WireGuardPeerFormDialog open onOpenChange={close} gatewayId={GW} />);
  const inputs = screen.getAllByRole('textbox') as HTMLInputElement[];
  fireEvent.change(inputs[0], { target: { value: 'laptop' } });
  fireEvent.change(inputs[1], { target: { value: 'cHVibGljLWtleQ==' } });
  fireEvent.change(inputs[2], { target: { value: '10.10.10.2/32' } });
  await waitFor(() => expect(api.getWireGuard).toHaveBeenCalledWith(GW));
  expect(screen.getByRole('button', { name: 'Create' })).toBeDisabled();
  expect(screen.getByText('Choose a server')).toBeInTheDocument();
});

it('places an OPNsense rule where the operator asks', async () => {
  renderWithProviders(<FirewallRuleFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  fireEvent.change(screen.getByRole('spinbutton', { name: 'Order' }), { target: { value: '100' } });
  const [, body] = await sent(api.pushRule, 'Push rule');
  expect(body.sequence).toBe(100);
});

it('leaves the position to OPNsense when the order is empty', async () => {
  renderWithProviders(<FirewallRuleFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  const [, body] = await sent(api.pushRule, 'Push rule');
  expect(body).not.toHaveProperty('sequence');
});

it('refuses an order OPNsense would not take', () => {
  renderWithProviders(<FirewallRuleFormDialog open onOpenChange={close} gatewayId={GW} vendor="opnsense" />);
  const order = screen.getByRole('spinbutton', { name: 'Order' });
  for (const value of ['0', '1000000', '1.5']) {
    fireEvent.change(order, { target: { value } });
    expect(screen.getByRole('button', { name: 'Push rule' })).toBeDisabled();
  }
  fireEvent.change(order, { target: { value: '999999' } });
  expect(screen.getByRole('button', { name: 'Push rule' })).toBeEnabled();
});

it('offers no order for a vendor FreeSDN cannot place rules on', () => {
  renderWithProviders(<FirewallRuleFormDialog open onOpenChange={close} gatewayId={GW} vendor="pfsense" />);
  expect(screen.queryByRole('spinbutton', { name: 'Order' })).toBeNull();
});
